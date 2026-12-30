<?php

declare(strict_types=1);

namespace Pushery\SQLens\Lint;

use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Capture\SingleFileFailure;
use Pushery\SQLens\Console\ExitCode;
use Pushery\SQLens\Contracts\DriverCanonicalization;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\DriverResolutionFailure;
use Pushery\SQLens\Findings\Result;
use Pushery\SQLens\Reporting\RunContext;
use WeakMap;

/**
 * Everything one lint run produced — the aggregate result, the reproducibility
 * header, and the exit code the gate reads — plus the one thing that is not a
 * finding: an unsupported engine.
 *
 * An unsupported connection (SQLite, MariaDB) is carried as its own named failure
 * rather than folded into the findings, because it is not a finding ABOUT the
 * migrations — nothing was linted — but a fact about the target. The command shows
 * its message and returns the misconfiguration exit code; the findings list stays
 * empty so the run produces no per-migration noise for an engine it never ran.
 */
final readonly class LintOutcome
{
    public function __construct(
        public Result $result,
        public RunContext $context,
        public ExitCode $exitCode,
        public string $connectionName,
        public ?DriverResolutionFailure $unsupported = null,
        public ?SingleFileFailure $fileFailure = null,
        /**
         * Which `--file` failed to resolve.
         *
         * It became necessary the moment the option accepted several: the failure is an enum and
         * cannot carry the path, so a run over four files that refused one of them could name the
         * reason and not the file. Naming the wrong half of that is worse than naming neither —
         * the reader checks the first file in the list and finds nothing wrong with it.
         */
        public ?string $fileFailurePath = null,
        /**
         * The migration FILES this run resolved as pending, in the order they will be applied.
         *
         * Carried out of the runner so a caller that needs to know which migrations are about to
         * run does not resolve them a second time. Two resolutions are two answers to one question,
         * and the one that drifted would win silently in whichever half read it.
         *
         * From the RESOLVER rather than from the findings, deliberately: a pending migration no
         * rule has anything to say about is still pending, and deriving this from findings would
         * make a clean deploy look like an empty one.
         *
         * @var list<string>
         */
        public array $pendingFiles = [],
        /**
         * The captured statements themselves, in the same form the rules were evaluated against.
         *
         * Objects rather than SQL strings, and that is the whole point: a `CapturedStatement`
         * already carries `canonicalSql`, `statementKind` and `targets`. A caller asking "which
         * tables need an exclusive lock" reads `targets` — the answer this run already produced —
         * instead of parsing the SQL a second time and risking a different one.
         *
         * @var list<CapturedStatement>
         */
        public array $pendingStatements = [],
        /**
         * Whether {@see self::$pendingStatements} holds everything the deploy will run.
         *
         * True only when every pending migration's `up()` was captured. A migration the capture could
         * not determine contributes no statements, and a caller asking "does any statement do X"
         * would read its absence as a no.
         */
        public bool $pendingStatementsComplete = false,
        /**
         * Whether the run read the migrations it was pointed at and judged them.
         *
         * The misconfiguration exit does not say the run looked at nothing: under
         * `sqlens.baseline.stale = error` a run that judged every migration ends on it too. A
         * caller that reads the exit code as "nothing was checked" asks this first. False unless
         * the run got that far, so an outcome built anywhere else keeps meaning one that did not.
         */
        public bool $examined = false,
        /**
         * Whether it was the baseline that ended this run on a misconfiguration: entries that
         * matched nothing, under `sqlens.baseline.stale = error`.
         *
         * Said on its own rather than inferred from the exit code and {@see self::$examined}, so a
         * caller that has to name the cause does not guess it.
         */
        public bool $staleBaselineBreaks = false,
        /**
         * The migrations the project has that this run did not read, by name.
         *
         * Every one that already ran on this database, and over `--file` every one it was not
         * given. The baseline entries about them are not this run's to judge, and a baseline this
         * run writes has to keep them rather than drop what it never looked at.
         *
         * @var list<string>
         */
        public array $unreadMigrations = [],
        /**
         * Why the configured baseline could not be read, naming the file, when that stopped the run.
         *
         * Carried as the reason rather than as a finding, as {@see $unsupported} is: nothing was
         * linted, and a run that could not read its own suppression list prints nothing a reader
         * could mistake for a verdict.
         */
        public ?string $unreadableBaseline = null,
        /**
         * What the shadow setup said for a person, one sentence each: what a refused provisioning
         * said beyond its reason, and a dump directive the replay did not run.
         *
         * The results carry the reason alone, because a detail such as the sessions holding a
         * template differs from one run to the next. The command writes these on STDERR.
         *
         * @var list<string>
         */
        public array $shadowNotes = [],
        /**
         * What the migration of each pending statement declares its `DO` blocks need, with
         * `#[DoBlockPrivilege]`, keyed by the statement itself.
         *
         * Null when no pending migration declares anything. Keyed by identity rather than by
         * position, so it cannot fall out of line with {@see self::$pendingStatements}.
         *
         * @var WeakMap<CapturedStatement, list<PrivilegeRequirement>>|null
         */
        public ?WeakMap $pendingDoBlockPrivileges = null,
        /**
         * The tables a pending migration the pre-scan kept from running creates and leaves empty,
         * with `Schema::create()` or a raw `CREATE TABLE`, read from its parse and sorted. A table a
         * text of the same migration fills from another source is left out.
         *
         * None of that migration's statements is among {@see self::$pendingStatements}, so a caller
         * asking whether a table starts empty finds no `CREATE TABLE` for these. Behind a guard the
         * create runs only where the table is missing, so a caller asks that as well.
         *
         * @var list<string>
         */
        public array $pendingCreatedUncaptured = [],
        /**
         * The grammar of the connection's driver, which read {@see self::$pendingStatements}, so a
         * caller matching words of them can tell them from the content of a string.
         */
        public ?DriverCanonicalization $pendingSyntax = null,
    ) {}

    /**
     * What the exit code means for this run, in a sentence.
     *
     * The misconfiguration exit's own description says nothing was audited. That is the refusal,
     * and it is false for a run the stale baseline ended after judging every migration it read.
     */
    public function gateMeaning(): string
    {
        return $this->staleBaselineBreaks
            ? 'Baseline entries matched nothing and sqlens.baseline.stale is error, so the baseline counts as misconfigured. The migrations were judged, and the stale entries are in the report.'
            : $this->exitCode->description();
    }

    /** Whether the run stopped because the target engine is not supported. */
    public function isUnsupported(): bool
    {
        return $this->unsupported instanceof DriverResolutionFailure;
    }
}
