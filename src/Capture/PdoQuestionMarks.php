<?php

declare(strict_types=1);

namespace Pushery\SQLens\Capture;

use Pushery\SQLens\Canonical\QuotedSpan;
use Pushery\SQLens\Canonical\ScanAt;

/**
 * The question marks PDO finds in a statement for PostgreSQL.
 *
 * The server knows its parameters as `$1` and `$2`. PDO finds every `?` of the statement itself, writes the
 * number in its place and hands the server the result. It reads SQL by a few rules of its own for that, and
 * where they differ from the server's, they decide which `?` takes which value. These are the rules of its
 * scanner for PostgreSQL, as PHP has it since 8.4:
 *
 * - An apostrophe or a double quote opens a literal wherever it stands, in a dollar-quoted string as well. A
 *   doubled quote goes on with the literal. Where no other quote closes it, the first half of the last
 *   doubled one does, and a quote with none behind it is a character like any other.
 * - An `e` in front of an apostrophe makes an escape string of the literal, where a backslash escapes the
 *   character behind it, unless nothing closes the literal then. The last letter of a word does so too.
 * - A tag such as `$$` or `$body$` opens a dollar-quoted string, in the middle of a name as well, and the same
 *   tag closes it. A `?` in there is no placeholder, but a `??` is still the escape for one `?`.
 * - A line comment ends at a line feed alone, and a block comment at its first closing mark. Behind a block
 *   comment that never closes PDO looks for nothing more.
 * - Several colons in a row belong together, and so do a colon and the word behind it.
 */
final readonly class PdoQuestionMarks
{
    /** The characters a rule begins with. PDO passes over any other one. */
    private const string BEGINNINGS = '?$eE\'":/-';

    /**
     * Every `?` PDO replaces, by offset: true for its escape `??`, false for a placeholder.
     *
     * @return array<int, bool>
     */
    public static function in(string $sql): array
    {
        $marks = [];
        $openTag = null;
        $at = 0;

        while (($at += strcspn($sql, self::BEGINNINGS, $at)) < strlen($sql)) {
            if ($sql[$at] === '?') {
                $escaped = ScanAt::startsWith($sql, $at, '??');

                if ($escaped || $openTag === null) {
                    $marks[$at] = $escaped;
                }

                $at += $escaped ? 2 : 1;

                continue;
            }

            $tag = QuotedSpan::dollarTagAt($sql, $at);

            if ($tag !== null) {
                // In a string, any other tag than its own is text.
                $openTag = match ($openTag) {
                    null => $tag,
                    $tag => null,
                    default => $openTag,
                };
                $at += strlen($tag);

                continue;
            }

            if (ScanAt::startsWith($sql, $at, '/*')) {
                $close = strpos($sql, '*/', $at + 2);

                if ($close === false) {
                    break;
                }

                $at = $close + 2;

                continue;
            }

            $at = self::endOfText($sql, $at) ?? $at + 1;
        }

        return $marks;
    }

    /**
     * One past the literal, the line comment or the colons that stand at $at, or null where none does.
     */
    private static function endOfText(string $sql, int $at): ?int
    {
        return match ($sql[$at]) {
            "'", '"' => self::endOfLiteral($sql, $at, false),
            'e', 'E' => ($sql[$at + 1] ?? '') === "'" ? self::endOfLiteral($sql, $at + 1, true) : null,
            '-' => ScanAt::startsWith($sql, $at, '--') ? $at + strcspn($sql, "\n", $at) : null,
            ':' => preg_match('/\G:(?::+|[A-Za-z0-9_]+)/', $sql, $colons, 0, $at) === 1 ? $at + strlen($colons[0]) : null,
            default => null,
        };
    }

    /**
     * One past the quote that closes the literal opening at $at, or null where none behind it does.
     */
    private static function endOfLiteral(string $sql, int $at, bool $backslashEscapes): ?int
    {
        $quote = $sql[$at];
        $end = null;
        $at++;

        while (($at += strcspn($sql, $backslashEscapes ? $quote.'\\' : $quote, $at)) < strlen($sql)) {
            if ($sql[$at] === $quote) {
                $end = $at + 1;

                if (($sql[$end] ?? '') !== $quote) {
                    return $end;
                }
            }

            // Past the second half of a doubled quote, or the character a backslash escapes.
            $at += 2;
        }

        return $end;
    }
}
