<?php

// Runs every case in ../cases through jeremykendall/php-domain-parser and writes ../fixtures/<group>.json with a
// provenance header.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Pdp\Domain;
use Pdp\DomainName;
use Pdp\Idna;
use Pdp\RegisteredName;
use Pdp\ResolvedDomain;
use Pdp\ResolvedDomainName;
use Pdp\ResourceUri;
use Pdp\Rules;
use Pdp\Storage\PsrStorageFactory;
use Pdp\Suffix;
use Pdp\SyntaxError;
use Pdp\TopLevelDomains;
use Pdp\UnableToLoadPublicSuffixList;
use Pdp\UnableToLoadResource;
use Pdp\UnableToLoadTopLevelDomainList;
use Pdp\UnableToResolveDomain;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Message\UriInterface;
use Psr\SimpleCache\CacheInterface;

date_default_timezone_set('UTC');

$root = dirname(__DIR__, 2);
$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$pslPath = $root . '/crates/laravel-rust-domain-parser-core/data/public_suffix_list.dat';
$ianaPath = $root . '/crates/laravel-rust-domain-parser-core/data/tlds-alpha-by-domain.txt';

$rules = Rules::fromPath($pslPath);
$tlds = TopLevelDomains::fromPath($ianaPath);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true, flags: JSON_THROW_ON_ERROR);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$caseFiles = glob($casesDir . '/*.json') ?: [];
sort($caseFiles);

foreach ($caseFiles as $file) {
    $group = basename($file, '.json');
    $cases = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($cases['cases'] as $case) {
        $out[] = [
            'id' => $case['id'],
            'fn' => $case['fn'],
            'in' => $case['in'],
            'out' => dispatch($case, $rules, $tlds),
        ];
    }
    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'icu' => defined('INTL_ICU_VERSION') ? INTL_ICU_VERSION : 'unknown',
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents(
        "$outDir/$group.json",
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}

/** @return array<string, mixed> */
function errorInfo(Throwable $e): array
{
    $short = (new ReflectionClass($e))->getShortName();
    $res = ['error' => $short];
    if ($e instanceof SyntaxError && null !== $e->idnaInfo()) {
        $res['idna_errors'] = $e->idnaInfo()->errors();
    }
    if ($e instanceof UnableToResolveDomain && null !== $e->domain()) {
        $res['domain'] = $e->domain()->value();
    }
    if ($e instanceof UnableToLoadResource && $e->getCode() > 0) {
        $res['status_code'] = $e->getCode();
    }
    return $res;
}

/** @return array<string, mixed> */
function serializeDomain(DomainName $d): array
{
    return [
        'value' => $d->value(),
        'to_string' => $d->toString(),
        'count' => count($d),
        'labels' => $d->labels(),
        'is_ascii' => $d->isAscii(),
        'is_absolute' => $d->isAbsolute(),
        'ascii' => $d->toAscii()->value(),
        'unicode' => $d->toUnicode()->value(),
    ];
}

/** @return array<string, mixed> */
function serializeSuffix(Pdp\EffectiveTopLevelDomain $s): array
{
    return [
        'value' => $s->value(),
        'to_string' => $s->toString(),
        'count' => count($s),
        'is_known' => $s->isKnown(),
        'is_public_suffix' => $s->isPublicSuffix(),
        'is_icann' => $s->isICANN(),
        'is_private' => $s->isPrivate(),
        'is_iana' => $s->isIANA(),
        'is_absolute' => $s->isAbsolute(),
        'ascii' => $s->toAscii()->value(),
        'unicode' => $s->toUnicode()->value(),
    ];
}

/** @return array<string, mixed> */
function serializeResolved(ResolvedDomainName $r): array
{
    return [
        'value' => $r->value(),
        'to_string' => $r->toString(),
        'count' => count($r),
        'is_absolute' => $r->isAbsolute(),
        'domain' => $r->domain()->value(),
        'registrable_domain' => $r->registrableDomain()->value(),
        'second_level_domain' => $r->secondLevelDomain()->value(),
        'sub_domain' => $r->subDomain()->value(),
        'suffix' => serializeSuffix($r->suffix()),
        'ascii' => $r->toAscii()->value(),
        'unicode' => $r->toUnicode()->value(),
    ];
}

/**
 * @param array<string, mixed> $case
 * @return array<string, mixed>
 */
function dispatch(array $case, Rules $rules, TopLevelDomains $tlds): array
{
    $in = $case['in'];
    try {
        return match ($case['fn']) {
            'domain.inspect' => [
                'ok' => serializeDomain(
                    'idna2003' === $in['mode']
                        ? Domain::fromIDNA2003($in['value'])
                        : Domain::fromIDNA2008($in['value'])
                ),
            ],
            'registered_name.inspect' => [
                'ok' => serializeDomain(
                    'idna2003' === $in['mode']
                        ? RegisteredName::fromIDNA2003($in['value'])
                        : RegisteredName::fromIDNA2008($in['value'])
                ),
            ],
            'domain.labels_and_keys' => (function () use ($in): array {
                $d = Domain::fromIDNA2008($in['value']);
                $byIdx = [];
                foreach ($in['indices'] as $idx) {
                    $byIdx[(string) $idx] = $d->label($idx);
                }
                return [
                    'ok' => [
                        'labels' => $d->labels(),
                        'all_keys' => $d->keys(),
                        'query_keys' => $d->keys($in['query_label']),
                        'missing_keys' => $d->keys($in['missing_label']),
                        'by_index' => $byIdx,
                    ],
                ];
            })(),
            'domain.mutate' => (function () use ($in): array {
                $d = Domain::fromIDNA2008($in['value']);
                $res = match ($in['op']) {
                    'prepend' => $d->prepend($in['arg']),
                    'append' => $d->append($in['arg']),
                    'with_label' => $d->withLabel($in['key'], $in['arg']),
                    'without_label' => $d->withoutLabel(...$in['keys']),
                    'slice' => $d->slice($in['offset'], $in['length']),
                    'clear' => $d->clear(),
                    'with_root_label' => $d->withRootLabel(),
                    'without_root_label' => $d->withoutRootLabel(),
                    default => throw new InvalidArgumentException("unknown op {$in['op']}"),
                };
                return ['ok' => serializeDomain($res)];
            })(),
            'domain.when' => (function () use ($in): array {
                $d = Domain::fromIDNA2008($in['value']);
                $apply = fn (string $op) => fn (Domain $x): Domain => match ($op) {
                    'with_root_label' => $x->withRootLabel(),
                    'without_root_label' => $x->withoutRootLabel(),
                    'clear' => $x->clear(),
                    default => $x,
                };
                $res = $d->when($in['condition'], $apply($in['on_success']), $apply($in['on_fail']));
                return ['ok' => serializeDomain($res)];
            })(),
            'idna.to_ascii' => (function () use ($in): array {
                $opts = 'idna2003' === $in['mode'] ? Idna::IDNA2003_ASCII : Idna::IDNA2008_ASCII;
                $info = Idna::toAscii($in['domain'], $opts);
                return [
                    'ok' => [
                        'result' => $info->result(),
                        'is_transitional_different' => $info->isTransitionalDifferent(),
                        'errors' => $info->errors(),
                    ],
                ];
            })(),
            'idna.to_unicode' => (function () use ($in): array {
                $opts = 'idna2003' === $in['mode'] ? Idna::IDNA2003_UNICODE : Idna::IDNA2008_UNICODE;
                $info = Idna::toUnicode($in['domain'], $opts);
                return [
                    'ok' => [
                        'result' => $info->result(),
                        'is_transitional_different' => $info->isTransitionalDifferent(),
                        'errors' => $info->errors(),
                    ],
                ];
            })(),
            'suffix.inspect' => [
                'ok' => serializeSuffix(match ($in['kind']) {
                    'icann' => Suffix::fromICANN($in['value']),
                    'private' => Suffix::fromPrivate($in['value']),
                    'iana' => Suffix::fromIANA($in['value']),
                    'unknown' => Suffix::fromUnknown($in['value']),
                    default => throw new InvalidArgumentException("unknown kind {$in['kind']}"),
                }),
            ],
            'suffix.normalize' => (function () use ($in): array {
                $s = Suffix::fromICANN($in['suffix']);
                $d = Domain::fromIDNA2008($in['domain']);
                return ['ok' => serializeSuffix($s->normalize($d))];
            })(),
            'resolved.from' => [
                'ok' => serializeResolved(match ($in['kind']) {
                    'icann' => ResolvedDomain::fromICANN($in['domain'], $in['suffix_length']),
                    'private' => ResolvedDomain::fromPrivate($in['domain'], $in['suffix_length']),
                    'iana' => ResolvedDomain::fromIANA($in['domain']),
                    'unknown' => ResolvedDomain::fromUnknown($in['domain'], $in['suffix_length']),
                    default => throw new InvalidArgumentException("unknown kind {$in['kind']}"),
                }),
            ],
            'resolved.mutate' => (function () use ($in): array {
                $base = match ($in['kind']) {
                    'icann' => ResolvedDomain::fromICANN($in['domain'], $in['suffix_length']),
                    'private' => ResolvedDomain::fromPrivate($in['domain'], $in['suffix_length']),
                    'iana' => ResolvedDomain::fromIANA($in['domain']),
                    'unknown' => ResolvedDomain::fromUnknown($in['domain'], $in['suffix_length']),
                    default => throw new InvalidArgumentException("unknown kind {$in['kind']}"),
                };
                $res = match ($in['op']) {
                    'with_root_label' => $base->withRootLabel(),
                    'without_root_label' => $base->withoutRootLabel(),
                    'with_suffix' => $base->withSuffix(match ($in['suffix_kind']) {
                        'icann' => Suffix::fromICANN($in['arg']),
                        'private' => Suffix::fromPrivate($in['arg']),
                        'iana' => Suffix::fromIANA($in['arg']),
                        'unknown' => Suffix::fromUnknown($in['arg']),
                        default => throw new InvalidArgumentException("unknown suffix_kind"),
                    }),
                    'with_subdomain' => $base->withSubDomain($in['arg']),
                    'with_sld' => $base->withSecondLevelDomain($in['arg']),
                    default => throw new InvalidArgumentException("unknown op {$in['op']}"),
                };
                return ['ok' => serializeResolved($res)];
            })(),
            'rules.resolve' => [
                'ok' => serializeResolved(match ($in['method']) {
                    'resolve' => $rules->resolve($in['host']),
                    'getCookieDomain' => $rules->getCookieDomain($in['host']),
                    'getICANNDomain' => $rules->getICANNDomain($in['host']),
                    'getPrivateDomain' => $rules->getPrivateDomain($in['host']),
                    default => throw new InvalidArgumentException("unknown method {$in['method']}"),
                }),
            ],
            'rules.from_string' => (function () use ($in): array {
                $r = Rules::fromString($in['content']);
                $resolved = [];
                foreach ($in['hosts'] as $h) {
                    $resolved[$h] = serializeResolved($r->resolve($h));
                }
                return ['ok' => ['resolved' => $resolved]];
            })(),
            'rules.from_path' => [
                'ok' => ['loaded' => Rules::fromPath($in['path']) instanceof Rules],
            ],
            'tlds.from_string' => (function () use ($in): array {
                $list = TopLevelDomains::fromString($in['content']);
                return [
                    'ok' => [
                        'version' => $list->version(),
                        'last_updated' => $list->lastUpdated()->format(DATE_ATOM),
                        'count' => count($list),
                        'is_empty' => $list->isEmpty(),
                        'items' => iterator_to_array($list),
                    ],
                ];
            })(),
            'tlds.from_path' => [
                'ok' => ['loaded' => TopLevelDomains::fromPath($in['path']) instanceof TopLevelDomains],
            ],
            'tlds.resolve' => [
                'ok' => serializeResolved(match ($in['method']) {
                    'resolve' => $tlds->resolve($in['host']),
                    'getIANADomain' => $tlds->getIANADomain($in['host']),
                    default => throw new InvalidArgumentException("unknown method {$in['method']}"),
                }),
            ],
            'storage.uris' => [
                'ok' => [
                    'public_suffix_list_uri' => ResourceUri::PUBLIC_SUFFIX_LIST_URI,
                    'top_level_domain_list_uri' => ResourceUri::TOP_LEVEL_DOMAIN_LIST_URI,
                ],
            ],
            'storage.rules_flow' => runStorageFlow('rules', $in),
            'storage.tlds_flow' => runStorageFlow('tlds', $in),
            default => throw new InvalidArgumentException("unknown fn {$case['fn']}"),
        };
    } catch (Throwable $e) {
        return errorInfo($e);
    }
}

/**
 * @param array<string, mixed> $in
 * @return array<string, mixed>
 */
function runStorageFlow(string $kind, array $in): array
{
    $cache = new class () implements CacheInterface {
        /** @var array<string, mixed> */
        public array $store = [];
        public function get(string $key, mixed $default = null): mixed { return $this->store[$key] ?? $default; }
        public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool { $this->store[$key] = $value; return true; }
        public function delete(string $key): bool { unset($this->store[$key]); return true; }
        public function clear(): bool { $this->store = []; return true; }
        public function getMultiple(iterable $keys, mixed $default = null): iterable { return []; }
        public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool { return true; }
        public function deleteMultiple(iterable $keys): bool { return true; }
        public function has(string $key): bool { return array_key_exists($key, $this->store); }
    };

    $httpCalls = 0;
    $status = (int) $in['status'];
    $body = (string) $in['body'];

    $client = new class ($status, $body, $httpCalls) implements ClientInterface {
        public function __construct(private int $status, private string $body, private int &$calls) {}
        public function sendRequest(RequestInterface $request): ResponseInterface
        {
            $this->calls++;
            $body = $this->body;
            $status = $this->status;
            $stream = new class ($body) implements StreamInterface {
                public function __construct(private string $data) {}
                public function __toString(): string { return $this->data; }
                public function close(): void {}
                public function detach() { return null; }
                public function getSize(): ?int { return strlen($this->data); }
                public function tell(): int { return 0; }
                public function eof(): bool { return true; }
                public function isSeekable(): bool { return false; }
                public function seek(int $offset, int $whence = SEEK_SET): void {}
                public function rewind(): void {}
                public function isWritable(): bool { return false; }
                public function write(string $string): int { return 0; }
                public function isReadable(): bool { return true; }
                public function read(int $length): string { return $this->data; }
                public function getContents(): string { return $this->data; }
                public function getMetadata(?string $key = null) { return null; }
            };
            return new class ($status, $stream) implements ResponseInterface {
                public function __construct(private int $status, private StreamInterface $stream) {}
                public function getProtocolVersion(): string { return '1.1'; }
                public function withProtocolVersion(string $version): ResponseInterface { return $this; }
                public function getHeaders(): array { return []; }
                public function hasHeader(string $name): bool { return false; }
                public function getHeader(string $name): array { return []; }
                public function getHeaderLine(string $name): string { return ''; }
                public function withHeader(string $name, $value): ResponseInterface { return $this; }
                public function withAddedHeader(string $name, $value): ResponseInterface { return $this; }
                public function withoutHeader(string $name): ResponseInterface { return $this; }
                public function getBody(): StreamInterface { return $this->stream; }
                public function withBody(StreamInterface $body): ResponseInterface { return $this; }
                public function getStatusCode(): int { return $this->status; }
                public function withStatus(int $code, string $reasonPhrase = ''): ResponseInterface { return $this; }
                public function getReasonPhrase(): string { return ''; }
            };
        }
    };

    $requestFactory = new class () implements RequestFactoryInterface {
        public function createRequest(string $method, $uri): RequestInterface
        {
            return new class () implements RequestInterface {
                public function getProtocolVersion(): string { return '1.1'; }
                public function withProtocolVersion(string $version): RequestInterface { return $this; }
                public function getHeaders(): array { return []; }
                public function hasHeader(string $name): bool { return false; }
                public function getHeader(string $name): array { return []; }
                public function getHeaderLine(string $name): string { return ''; }
                public function withHeader(string $name, $value): RequestInterface { return $this; }
                public function withAddedHeader(string $name, $value): RequestInterface { return $this; }
                public function withoutHeader(string $name): RequestInterface { return $this; }
                public function getBody(): StreamInterface { throw new RuntimeException('unused'); }
                public function withBody(StreamInterface $body): RequestInterface { return $this; }
                public function getRequestTarget(): string { return '/'; }
                public function withRequestTarget(string $requestTarget): RequestInterface { return $this; }
                public function getMethod(): string { return 'GET'; }
                public function withMethod(string $method): RequestInterface { return $this; }
                public function getUri(): UriInterface { throw new RuntimeException('unused'); }
                public function withUri(UriInterface $uri, bool $preserveHost = false): RequestInterface { return $this; }
            };
        }
    };

    $factory = new PsrStorageFactory($cache, $client, $requestFactory);
    if ('rules' === $kind) {
        $storage = $factory->createPublicSuffixListStorage('pdp_', 3600);
        $first = $storage->get($in['uri']);
        $second = $storage->get($in['uri']);
        $deleted = $storage->delete($in['uri']);
        $third = $storage->get($in['uri']);
        return [
            'ok' => [
                'http_calls' => $httpCalls,
                'deleted' => $deleted,
                'resolved' => serializeResolved($first->resolve($in['host'])),
                'second_matches' => $first->resolve($in['host'])->value() === $second->resolve($in['host'])->value(),
                'third_matches' => $first->resolve($in['host'])->value() === $third->resolve($in['host'])->value(),
            ],
        ];
    }

    $storage = $factory->createTopLevelDomainListStorage('pdp_', 3600);
    $first = $storage->get($in['uri']);
    $second = $storage->get($in['uri']);
    $deleted = $storage->delete($in['uri']);
    $third = $storage->get($in['uri']);
    return [
        'ok' => [
            'http_calls' => $httpCalls,
            'deleted' => $deleted,
            'resolved' => serializeResolved($first->resolve($in['host'])),
            'second_matches' => $first->resolve($in['host'])->value() === $second->resolve($in['host'])->value(),
            'third_matches' => $first->resolve($in['host'])->value() === $third->resolve($in['host'])->value(),
        ],
    ];
}
