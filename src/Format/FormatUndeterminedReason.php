<?php

declare(strict_types=1);

namespace Pushery\SQLens\Format;

/**
 * Why a formatter could not answer — a named value, never a free-text sentence.
 *
 * The three-valued discipline the rest of this package runs on, applied to formatting. A formatter
 * that returned the INPUT when it could not format would be indistinguishable from one that decided
 * the input was already correct, and `--check` would then report a file as clean because nothing
 * managed to look at it.
 *
 * Named rather than a string for the reason every other reason enum here is: a consumer has to be
 * able to COUNT them. "The binary is missing" happens on every machine that never installed it, and
 * "this statement could not be parsed" is a defect worth a ticket — a report where both arrive as
 * prose cannot tell a team which of the two they have.
 */
enum FormatUndeterminedReason: string
{
    /** The external binary this backend needs is not installed. */
    case ToolMissing = 'format_tool_missing';

    /*
     * There is no "version unsupported" case. The two other external-tool adapters in this package
     * have a version window (`SquawkTool::MINIMUM_VERSION`, `PglsTool::MINIMUM_VERSION`); the format
     * backends have no version concept at all, so nothing could produce such a case.
     *
     * That matters here more than it would in an internal enum: this is a string-backed enum whose
     * values travel in the JSON envelope, so the case list is part of what a consumer may switch on
     * — and 1.0 freezes it. A value that cannot occur is a promise with no producer.
     *
     * It is added the day a format backend gets a measured version window, and not before. The
     * alternative — inventing a window nobody measured — would refuse working installs.
     */

    /** It ran and did not finish inside the budget. */
    case ToolTimedOut = 'format_tool_timed_out';

    /** It ran, and a signal ended it before it answered: a crash, or a kill from outside. */
    case ToolCrashed = 'format_tool_crashed';

    /** It ran, failed, and said why in a way this adapter passes through rather than interprets. */
    case ToolRefused = 'format_tool_refused';

    /**
     * It ran and answered, and the answer was not used: it no longer reads as the statement it was
     * given.
     *
     * Its own case rather than {@see self::ToolRefused}, because the two send a reader to different
     * places. A refusal is the tool's verdict about the SQL, in the tool's words. This is sqlens's
     * verdict about the TOOL: pgFormatter 5.11 was measured writing `U&'d\0061t'` as `U & 'd\0061t'`,
     * and SQLFluff 4.3.0 on MySQL moving `--1` in front of a `SELECT`. The SQL was fine; the output
     * would have been a different statement, and the detail names the first token that changed.
     */
    case ToolOutputRejected = 'format_tool_output_rejected';

    /** The statement could not be parsed, so no formatting of it would be trustworthy. */
    case Unparsable = 'format_unparsable';

    /**
     * A style option this backend cannot express.
     *
     * Reported rather than silently ignored, and that is the whole point of having it: a formatter
     * that dropped `leading_commas` would produce output a project did not ask for and no
     * signal that it had happened — and the next run would rewrite every file again.
     */
    case StyleNotExpressible = 'format_style_not_expressible';

    /** The backend does not handle this dialect at all. */
    case DialectUnsupported = 'format_dialect_unsupported';

    /**
     * The file itself could not be read — permissions, a broken symlink, a race with something
     * that deleted it mid-run.
     *
     * Its own case rather than folding into {@see self::Unparsable}, because that answer would be
     * actively misleading. An unreadable file read as an empty string is "the statement is empty,
     * so there is nothing to format" — a verdict about SQL, over a file whose SQL nobody ever saw.
     * The run would be right that something was undetermined and wrong about what, so a reader
     * would go looking at their query when the problem is a mode bit.
     *
     * A skip without a reason is a bug in this package. A skip with the wrong reason is worse: it
     * spends someone's afternoon before it is caught.
     */
    case FileUnreadable = 'format_file_unreadable';

    /**
     * The formatted file could not be written back: a directory the run may not write into, a
     * volume mounted read-only, a name too long for the temporary file beside it.
     *
     * Its own case because the run did everything else right. The SQL was read and formatted, and
     * only the write failed, so what a reader has to look at is the file's permissions rather than
     * the statement. Reported as formatted, the file stayed as it was while the run ended clean.
     */
    case FileUnwritable = 'format_file_unwritable';
}
