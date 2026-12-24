<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

use Pushery\SQLens\Contracts\DeclaresExecutableComments;
use Pushery\SQLens\Contracts\DriverCanonicalization;

/**
 * The text of a statement without its comments, for a reader that matches words of it.
 *
 * Canonicalization keeps every comment where it stands, and the classifier passes over them. A pattern that
 * starts at the first word of a statement or ends at its last one cannot: a comment in front keeps it from the
 * statement it was written for. Here a comment is the whitespace the server takes it for. Together with the
 * whitespace around it, it becomes one blank, and none in front of a comma, a semicolon or a closing
 * parenthesis, as in the canonical form.
 *
 * A comment mark inside a string literal, a quoted name or a dollar-quoted body is text and stays. So does the
 * text of a comment the server runs ({@see DeclaresExecutableComments}): only its marks go. A server older than
 * the version such a mark can carry skips that text, which stays here.
 */
final readonly class CommentFreeStatement
{
    public static function of(string $sql, DriverCanonicalization $driver): string
    {
        // The canonical form ends without whitespace. MySQL knows a comment of two dashes by the whitespace behind
        // them, so one that says nothing at the end of a statement gets it back here.
        $sql .= ' ';
        $length = strlen($sql);
        $comments = new CommentScan($sql, $driver);
        $text = '';
        $at = 0;

        while ($at < $length) {
            $end = $comments->endOfOneAt($at);

            if ($end === null) {
                $end = QuotedSpan::endOfOneAt($sql, $at, $driver) ?? $at + 1;
                $text .= substr($sql, $at, $end - $at);
                $at = $end;

                continue;
            }

            $at = $end + strspn($sql, " \t\n\r\v\f", $end);
            $text = rtrim($text).(in_array($sql[$at] ?? '', [',', ';', ')'], true) ? '' : ' ');
        }

        return trim($text);
    }
}
