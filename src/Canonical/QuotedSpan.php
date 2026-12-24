<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

use Pushery\SQLens\Contracts\DriverCanonicalization;

/**
 * Where a span ends that the statement's own syntax does not read: a string literal, a quoted
 * identifier, a dollar-quoted string, a block comment.
 *
 * One answer for every stage that walks a statement, because the stages that each carried their own
 * scanner knew only the doubled delimiter. MySQL also escapes a delimiter with a backslash, and
 * Laravel writes a column comment through `addslashes()`, so `comment 'the setting\'s key'` is one
 * literal. A scanner that ended it at `\'` read the rest of the statement as a literal that never
 * closes: the keywords after it stayed lower case, a `PRIMARY KEY` went unseen, and the text inside
 * the literal was rewritten.
 *
 * A backslash escapes only inside a string literal, and only where the driver says so
 * ({@see DriverCanonicalization::usesBackslashStringEscapes()}) or where the literal is an escape
 * string, `E'…'`, which reads backslash escapes even where plain literals do not. Inside a quoted
 * identifier the doubled quote is the only escape on both engines. A block comment ends at its first
 * closing marker unless the engine nests them ({@see DriverCanonicalization::nestsBlockComments()}).
 */
final class QuotedSpan
{
    /**
     * One past the name, the literal, the quoted name or the dollar-quoted string that stands at $at for the
     * server of $driver, or null where none does. One that never closes runs to the end.
     */
    public static function endOfOneAt(string $sql, int $at, DriverCanonicalization $driver): ?int
    {
        // A dollar sign inside a name is a part of it, as in `audit$log$2024`, and opens no string.
        if (preg_match('/\G[A-Za-z_\x80-\xff][A-Za-z0-9_$\x80-\xff]*/', $sql, $name, 0, $at) === 1) {
            return $at + strlen($name[0]);
        }

        $tag = $driver->supportsDollarQuotedStrings() ? self::dollarTagAt($sql, $at) : null;

        if ($tag !== null) {
            return self::endOfDollarQuoted($sql, $at, $tag) ?? strlen($sql);
        }

        $literal = ScanAt::firstOf($sql, $at, $driver->stringLiteralDelimiters());

        if ($literal !== null) {
            return self::endOfLiteral($sql, $at, $literal, $driver->usesBackslashStringEscapes()) ?? strlen($sql);
        }

        return ScanAt::startsWith($sql, $at, $driver->quotingCharacter())
            ? self::endOfQuotedIdentifier($sql, $at, $driver->quotingCharacter()) ?? strlen($sql)
            : null;
    }

    /**
     * One past the closing delimiter of the string literal that opens at $start, or null when it
     * never closes.
     */
    public static function endOfLiteral(string $sql, int $start, string $delimiter, bool $backslashEscapes): ?int
    {
        $backslashEscapes = $backslashEscapes || ($delimiter === "'" && self::opensEscapeString($sql, $start));
        $length = strlen($sql);
        $i = $start + 1;

        while ($i < $length) {
            $char = $sql[$i];

            if ($backslashEscapes && $char === '\\') {
                $i += 2;

                continue;
            }

            if ($char === $delimiter) {
                // A doubled delimiter is one escaped character, not a close followed by an open.
                if (($sql[$i + 1] ?? '') === $delimiter) {
                    $i += 2;

                    continue;
                }

                return $i + 1;
            }

            $i++;
        }

        return null;
    }

    /**
     * One past the closing quote of the identifier that opens at $start, or null when it never
     * closes.
     */
    public static function endOfQuotedIdentifier(string $sql, int $start, string $quote): ?int
    {
        return self::endOfLiteral($sql, $start, $quote, false);
    }

    /**
     * The tag of a dollar-quoted string that stands at $at, `$$` or `$name$`, or null where none does.
     * A digit begins no tag, so `$1$` is none. Only the reader of an engine that has such strings asks
     * ({@see DriverCanonicalization::supportsDollarQuotedStrings()}). To the server a `$` inside a name
     * is a part of that name, so a reader that follows the server passes a name over whole, as
     * {@see self::endOfOneAt()} does. The stages of the canonical form find a tag with a pattern of their own.
     */
    public static function dollarTagAt(string $sql, int $at): ?string
    {
        return ($sql[$at] ?? '') === '$' && preg_match('/\G\$(?:[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)?\$/', $sql, $tag, 0, $at) === 1
            ? $tag[0]
            : null;
    }

    /**
     * One past the tag that closes the dollar-quoted string opening at $start, or null when it never
     * closes. Any other tag in it is a part of its text.
     */
    public static function endOfDollarQuoted(string $sql, int $start, string $tag): ?int
    {
        $close = strpos($sql, $tag, $start + strlen($tag));

        return $close === false ? null : $close + strlen($tag);
    }

    /**
     * One past the marker that closes the block comment opening at $start, or null when it never
     * closes. Where comments nest, every comment opened inside it needs a close of its own.
     */
    public static function endOfBlockComment(string $sql, int $start, bool $nests): ?int
    {
        $length = strlen($sql);
        $depth = 1;
        $i = $start + 2;

        while ($i < $length - 1) {
            $pair = $sql[$i].$sql[$i + 1];

            if ($pair === '*/') {
                $depth--;
                $i += 2;

                if ($depth === 0) {
                    return $i;
                }

                continue;
            }

            if ($nests && $pair === '/*') {
                $depth++;
                $i += 2;

                continue;
            }

            $i++;
        }

        return null;
    }

    /**
     * Whether the quote at $at opens an escape string: a single quote right after a standalone `E`.
     *
     * Standalone means the character before the `E` does not continue a word, so the `E` that ends
     * `ELSE'x'` does not count. On an engine whose plain literals take backslash escapes already,
     * the answer changes nothing.
     */
    private static function opensEscapeString(string $sql, int $at): bool
    {
        if ($at === 0 || strtoupper($sql[$at - 1]) !== 'E') {
            return false;
        }

        return $at === 1 || preg_match('/[A-Za-z0-9_$]/', $sql[$at - 2]) !== 1;
    }
}
