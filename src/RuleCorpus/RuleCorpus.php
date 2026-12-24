<?php

declare(strict_types=1);

namespace Pushery\SQLens\RuleCorpus;

use Pushery\SQLens\Format\SafeFileWriter;
use RuntimeException;

/**
 * The rule corpus as a file: its header, its encoding, its version and its fingerprint.
 *
 * The corpus is read by engines written in other languages, so everything here is decided by the
 * bytes of one JSON file. An engine pins a corpus by its `version` and its `fingerprint`. The
 * fingerprint is the SHA-256 of the file with its own value replaced by `sha256:` and sixty-four
 * zeros, which any language can recompute with a string replacement and a hash: the value occurs
 * once in the file, and that occurrence is the one replaced.
 */
final class RuleCorpus
{
    /** The format of the file; a change an engine has to read differently raises it. */
    public const int SCHEMA_VERSION = 1;

    /** The suite whose rules the corpus describes. */
    public const string SUITE = 'lint';

    /** The engine whose examples the corpus carries as statements. */
    public const string DRIVER = 'pgsql';

    /** The server version the examples are compiled for and judged on. */
    public const string SERVER_VERSION = '18.4';

    /** The profile the findings are judged under. */
    public const string PROFILE = 'ci';

    /** The day the examples are captured and judged on. */
    public const string TODAY = '2026-01-01';

    /** The fingerprint value the hash is taken over. */
    public const string UNSET_FINGERPRINT = 'sha256:0000000000000000000000000000000000000000000000000000000000000000';

    private const string ABOUT = 'The rules of the SQLens lint suite, and for each PostgreSQL rule the SQL its examples send with the findings they draw. Built from the rule register and the rule examples that ship beside it, and rebuilt whenever either changes.';

    /** Where the corpus ships. */
    public static function path(): string
    {
        return dirname(__DIR__, 2).'/resources/data/rule-corpus.json';
    }

    /**
     * The file for a corpus body at a version, fingerprint included.
     *
     * @param  array<string, mixed>  $body  the sections after the header, in the order they are written
     */
    public static function encode(array $body, int $version): string
    {
        $unset = self::document($body, $version, self::UNSET_FINGERPRINT);

        return self::document($body, $version, 'sha256:'.hash('sha256', $unset));
    }

    /**
     * The version a corpus body gets: the committed version when the body encodes to the committed
     * file byte for byte, the next one when it does not, and 1 when nothing is committed yet.
     *
     * @param  array<string, mixed>  $body
     */
    public static function versionFor(array $body, ?string $committed): int
    {
        if ($committed === null) {
            return 1;
        }

        $decoded = json_decode($committed, true, 512, JSON_THROW_ON_ERROR);
        $version = is_array($decoded) ? ($decoded['version'] ?? null) : null;

        if (! is_int($version) || $version < 1) {
            throw new RuntimeException('The committed rule corpus carries no version. Restore it from version control instead of starting its versions over.');
        }

        return self::encode($body, $version) === $committed ? $version : $version + 1;
    }

    /**
     * Writes the corpus for a body to a file, keeping the file's version where its content stays.
     *
     * @param  array<string, mixed>  $body
     * @return bool true when the file changed, false when it already held this corpus
     */
    public static function write(string $path, array $body): bool
    {
        $committed = is_file($path) ? file_get_contents($path) : false;
        $committed = is_string($committed) ? $committed : null;
        $bytes = self::encode($body, self::versionFor($body, $committed));

        if ($bytes === $committed) {
            return false;
        }

        return SafeFileWriter::ensure($path, $bytes) ?: throw new RuntimeException(sprintf('The rule corpus could not be written to %s.', $path));
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private static function document(array $body, int $version, string $fingerprint): string
    {
        return json_encode([
            'schema_version' => self::SCHEMA_VERSION,
            'version' => $version,
            'fingerprint' => $fingerprint,
            'about' => self::ABOUT,
            'suite' => self::SUITE,
            'driver' => self::DRIVER,
            'server_version' => self::SERVER_VERSION,
            'profile' => self::PROFILE,
            'today' => self::TODAY,
            ...$body,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
    }
}
