<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

use Pushery\SQLens\Contracts\DeclaresExecutableComments;
use Pushery\SQLens\Contracts\DriverCanonicalization;

/**
 * Where the comments of a statement end, for a reader that walks it from its first character to its last.
 *
 * The reader asks at every position it stands on outside a literal and a quoted name. A comment is passed
 * over whole. A comment whose text the server runs ({@see DeclaresExecutableComments}) is a part of the
 * statement, so only its marks are passed over, the opening one with its version and the closing one, and
 * the reader walks the text between them like any other. That is why the scan remembers whether it is in
 * one: `*` and `/` close such a comment there, and are two operators anywhere else.
 */
final class CommentScan
{
    /** @var list<string> */
    private readonly array $comments;

    /** @var list<string> */
    private readonly array $marks;

    private readonly string $lineEnds;

    /** Whether the walk stands in a comment whose text the server runs. */
    private bool $marked = false;

    public function __construct(private readonly string $sql, private readonly DriverCanonicalization $driver)
    {
        $this->comments = $driver->commentSyntaxes();
        $this->marks = self::marksOf($driver);
        $this->lineEnds = self::lineEndsOf($driver);
    }

    /**
     * What opens a comment whose text the server of $driver runs, or nothing where the driver declares none.
     *
     * @return list<string>
     */
    public static function marksOf(DriverCanonicalization $driver): array
    {
        return $driver instanceof DeclaresExecutableComments ? $driver->executableCommentMarks() : [];
    }

    /**
     * The characters that end a line comment for the server of $driver.
     *
     * A line feed does everywhere. A carriage return does as well, as on PostgreSQL, unless the driver names it
     * among the characters that may follow the two dashes. MySQL does, and it reads the comment on to the line
     * feed.
     */
    public static function lineEndsOf(DriverCanonicalization $driver): string
    {
        return in_array("--\r", $driver->commentSyntaxes(), true) ? "\n" : "\r\n";
    }

    /**
     * One past what a comment takes at $at, or null where the text there belongs to the statement. A comment
     * that never closes runs to the end.
     */
    public function endOfOneAt(int $at): ?int
    {
        if ($this->marked && ScanAt::startsWith($this->sql, $at, '*/')) {
            $this->marked = false;

            return $at + 2;
        }

        $mark = $this->marked ? null : ScanAt::firstOf($this->sql, $at, $this->marks);

        if ($mark !== null) {
            $this->marked = true;

            return $this->endOfVersion($at + strlen($mark));
        }

        $comment = ScanAt::firstOf($this->sql, $at, $this->comments);

        if ($comment === null) {
            return null;
        }

        return $comment === '/*'
            ? QuotedSpan::endOfBlockComment($this->sql, $at, $this->driver->nestsBlockComments()) ?? strlen($this->sql)
            : $at + strcspn($this->sql, $this->lineEnds, $at);
    }

    /**
     * One past the version at $at: five digits, or six in front of whitespace. Any other number there is
     * statement text, and so is what follows the fifth digit otherwise.
     */
    private function endOfVersion(int $at): int
    {
        return preg_match('/\G\d{5}(?:\d(?=\s))?/', $this->sql, $version, 0, $at) === 1 ? $at + strlen($version[0]) : $at;
    }
}
