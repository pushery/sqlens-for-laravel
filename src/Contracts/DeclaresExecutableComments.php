<?php

declare(strict_types=1);

namespace Pushery\SQLens\Contracts;

/**
 * A driver canonicalization whose server runs the text of some comments.
 *
 * MySQL executes what stands in a comment that opens with `/*!`, and PostgreSQL skips it. A reader that
 * passes over comments would pass over that SQL as well, so it asks the driver which comments are none to
 * its server.
 *
 * A separate contract rather than a method on {@see DriverCanonicalization}, so a canonicalization
 * registered through the extension registry keeps working unchanged. One that does not declare the
 * marks is read as it always was: every comment is a comment.
 */
interface DeclaresExecutableComments
{
    /**
     * What opens a block comment whose text the server runs. A version of five digits may follow it, or one
     * of six in front of whitespace, and a server older than that version skips the text.
     *
     * @return list<string>
     */
    public function executableCommentMarks(): array;
}
