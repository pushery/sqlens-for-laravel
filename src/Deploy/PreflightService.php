<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

use Illuminate\Contracts\Config\Repository;
use Pushery\SQLens\Audit\InstanceTarget;
use Pushery\SQLens\Catalog\CatalogReaderFactory;
use Pushery\SQLens\Catalog\PreflightConnection;
use Pushery\SQLens\Catalog\ReaderConnectionFactory;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Console\ExitCode;
use Pushery\SQLens\Contracts\ReadsSessionBounds;
use Pushery\SQLens\Contracts\SessionDefenses;
use Pushery\SQLens\Drivers\DriverRegistry;
use Pushery\SQLens\Drivers\MeasuredServerVersion;
use Pushery\SQLens\Findings\Result;
use Pushery\SQLens\Lint\LintRuns;
use Pushery\SQLens\Reporting\CaptureMode as ReportingCaptureMode;
use Pushery\SQLens\Reporting\ConfigRunContextCollector;
use Pushery\SQLens\Reporting\CredentialRedaction;
use Pushery\SQLens\Reporting\ReportedServerVersion;
use Pushery\SQLens\Rules\ServerVersion;
use Pushery\SQLens\Subjects\CaptureMode;
use Pushery\SQLens\Subjects\SubjectContext;
use Pushery\SQLens\Today;
use Throwable;

/**
 * The predeploy composition, moved out of the command that used to hold it.
 *
 * Nothing here is new. Every step, every comment and every ordering decision came from
 * `PredeployCommand::handle()` unchanged — what changed is only that a second caller may depend on
 * the shape instead of on the command. See {@see PreflightRuns} for why that mattered enough to
 * move.
 */
final readonly class PreflightService implements PreflightRuns
{
    /**
     * The configuration keys this service composes, as constants rather than inline strings.
     *
     * The key reaching `Repository::get()` is built (`'sqlens.preflight.'.$key`), so a typo in it is
     * invisible to every static check and to the config validator: an unknown key would be refused,
     * but a MISREAD one never matches and falls through to the shipped default. The gate would
     * keep working, ignoring what the project configured without a word.
     *
     * Named here so the test that reconciles them against `config/sqlens.php` and `ConfigSchema` has
     * something to reconcile, instead of parsing a concatenation out of this file.
     */
    public const string LONG_RUNNING_KEY = 'long_running_ms';

    public const string REPLICATION_LAG_KEY = 'replication_lag_ms';

    public function __construct(
        private Repository $config,
        private ReaderConnectionFactory $connections,
        private PreflightRunner $runner,
        private LintRuns $lint,
        private SessionDefenses $defenses,
        private CatalogReaderFactory $readers,
        private ReadsSessionBounds $sessionBounds,
        private ConfigRunContextCollector $runContext,
        private FindingEscalation $escalation,
        private DriverRegistry $drivers,
    ) {}

    public function run(?string $connection = null, ?string $profile = null, ?int $budgetMs = null): PreflightOutcome
    {
        // The clock starts here, before the session opens and before the pending migrations are
        // linted, because the budget is promised for the whole run. It used to start after the lint
        // half, so the reading, the capture and the rules over every pending migration ran outside
        // it, unbounded and unmeasured. The lint half cannot be interrupted; what it spends comes out
        // of what the catalog checks get, and a run where it spent everything reports the checks it
        // never reached as `undetermined`, with the budget named.
        $startedAt = hrtime(true);

        // The run's day, read once at the door and handed to the header. A `gmdate` further down
        // would be a second reading, and across midnight it names a day this run was not about.
        $today = Today::fromClock();
        $resolution = PreflightConnection::resolve($this->config);
        $name = $connection !== null && $connection !== '' ? $connection : $resolution->name;
        $profileName = $profile !== null && $profile !== '' ? $profile : 'predeploy';

        if ($name === null) {
            // Misconfiguration rather than a finding: nothing was learned about the database, and
            // reporting a clean run here would be the silent green this whole gate exists to refuse.
            return PreflightOutcome::refused((string) $resolution->skip?->detail, null, $profileName);
        }

        $preflight = $this->connections->forPreflight(
            $this->defenses,
            $this->readers,
            new SubjectContext(driver: '', profile: $profileName, strictTools: false),
            requested: $name,
        );

        if (! $preflight->session instanceof ReaderSession) {
            return PreflightOutcome::refused((string) $preflight->refusal?->detail, $name, $profileName);
        }

        $budget = $this->budgetMs($budgetMs);

        // The migrations this deploy is about to run, linted through the same entry point
        // `sqlens:lint` uses. Not a second rule engine and not a second resolution: the lint route
        // already owns resolve → capture → canonicalize → rule, and calling it here is what makes
        // the subset guarantee STRUCTURAL rather than asserted — the ids a predeploy run reports
        // cannot exceed the ids a lint run reports, because they come from the same call.
        //
        // `Pretend` and nothing else. A preflight may not execute a migration, and `Shadow` would
        // both be a second code path and create a database moments before a deploy.
        //
        // Baseline applied, deliberately. A rule a project suppressed stays suppressed here: an
        // answer that differed from CI's would make two runs over the same migrations disagree, and
        // whichever somebody read last would win.
        // Package migrations INCLUDED, and this one is not a preference. `sqlens:lint` leaves them
        // out by default because a finding inside somebody else's package is one a team cannot act
        // on, repeated on every run. A preflight asks a different question: what is this deploy
        // about to walk into. A package's migration runs in that deploy like any other and can take
        // an ACCESS EXCLUSIVE lock like any other, so leaving it out would answer the question
        // wrongly — and `pendingFiles` below is filled from this run, so the subset guarantee would
        // shrink with it, silently.
        $lint = $this->lint->run(
            connection: $name,
            migrationPaths: null,
            mode: CaptureMode::Pretend,
            applyBaseline: true,
            includeVendorMigrations: true,
        );

        // The lint half refused, and it is the half this gate stands on. An engine it does not
        // support behind a supported driver, a MariaDB behind `mysql`, comes back with no finding
        // and no pending migration, and the checks below would read "nothing pending" and pass: a
        // verdict about migrations nobody linted, moments before they run. The exit code decides,
        // as it does for the MCP tools in `RunRefusal`, because it is the engine's own summary of
        // "nothing was checked"; the named failure only words the reason. Unless the lint examined
        // everything and its baseline ended it: then the pending migrations were judged, and the
        // verdict below stops the deploy over the baseline instead.
        if ($lint->exitCode === ExitCode::Misconfiguration && ! $lint->examined) {
            return PreflightOutcome::refused(sprintf(
                'the pending migrations could not be linted, so this preflight checked nothing: %s.',
                rtrim($lint->unsupported->detail ?? $lint->unreadableBaseline ?? 'the lint run stopped as a misconfiguration', '.'),
            ), $name, $profileName);
        }

        $context = new PreflightContext(
            connection: $name,
            driver: $preflight->driver,
            serverVersion: $preflight->serverVersion instanceof ServerVersion
                ? $preflight->serverVersion
                : ServerVersion::of(0, 0, 0, $preflight->driver),
            session: $preflight->session,
            // Filled from the lint run above rather than resolved a second time. Two resolutions
            // would be two answers to "which migrations are pending", and the one that drifted
            // would win silently in whichever half read it.
            //
            // From the RESOLVER, not from the findings. The first version derived the files from
            // the findings' locations, and it was wrong in a way that only shows on a good day: a
            // pending migration no rule has anything to say about produced no finding, so it never
            // appeared here — and a clean deploy looked like an empty one.
            pending: new PendingWork(
                files: $lint->pendingFiles,
                statements: $lint->pendingStatements,
                statementsComplete: $lint->pendingStatementsComplete,
                declaredPrivileges: $lint->pendingDoBlockPrivileges,
                createdUncaptured: $lint->pendingCreatedUncaptured,
                syntax: $lint->pendingSyntax,
            ),
            profile: $profileName,
            deadlineAt: $startedAt + ($budget * 1_000_000),
            // Always the reader the preflight has. The disk headroom check asks how much space the
            // pending rewrite needs, and object sizes are the question it exists to answer rather
            // than a way of sharpening a finding. Withheld under the shipped `use_statistics = false`,
            // it ended undetermined on every migration that adds a column or an index, and ignored
            // the free space an operator had declared for exactly that comparison.
            statistics: $preflight->statistics,
            activity: $preflight->activity,
            migrationRole: $preflight->migrationRole,
            longRunningMs: $this->threshold(self::LONG_RUNNING_KEY, PreflightContext::DEFAULT_LONG_RUNNING_MS),
            replicationLagMs: $this->threshold(self::REPLICATION_LAG_KEY, PreflightContext::DEFAULT_REPLICATION_LAG_MS),
            // Read now, after the command applied its profile, which is when the lint half above read it.
            assumedServerVersion: is_string($pin = $this->config->get('sqlens.assume_server_version')) ? $pin : null,
        );

        // Redacted the moment the checks are done and before anything reads them. A database error
        // MESSAGE carries the connection block Laravel appends — host, user, database, the SQL — so
        // a reason that quotes one leaks the target's credentials into every surface at once: the
        // JSON report, the console, and the MCP answer. One place, every check, both callers.
        $report = $this->runner->run($context)->redactedWith(new CredentialRedaction($this->config));

        // Weighed against the live database before the budget is read off, so the reading it needs
        // comes out of the same budget every check spends rather than out of the slack afterwards.
        //
        // `use_statistics` decides this half. It is documented as deciding "whether checks may reason
        // about the server's table statistics", and escalating a severity by table size is where
        // that reasoning happens: a project that set it to `false` "where reproducibility matters
        // more than depth" gets no statistics-driven severities, which would otherwise be invisible,
        // because a severity that was escalated looks like one that was assigned.
        $escalation = $this->config->get('sqlens.use_statistics') === true
            ? $this->escalation->applyTo($lint->result->findings, $context)
            : new EscalationOutcome($lint->result->findings);

        // What the run cost, from the START rather than as the budget minus what is left. The
        // remainder is floored at zero, so that spelling reported a run that took eight times its
        // budget as having used exactly its budget, the one value that means "on time" to a deploy
        // script reading the header. `sqlens:postdeploy` measures the same way for the same reason.
        $consumed = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        // Read from the same call the check judges on: two reads of one fact are two chances to
        // disagree, and the disagreement would surface as a header claiming a bound beside a verdict
        // saying there is none.
        try {
            $timeouts = $this->sessionBounds->inForce($context->driver, $context->session);
        } catch (Throwable) {
            // A header that cannot say is silent rather than optimistic. The check reports the same
            // failure as a named `undetermined`, so nothing is lost by leaving this empty — the run
            // stays fail-closed either way.
            //
            // Read through the `ReadsSessionBounds` seam rather than an inline `new`, which is what
            // makes this arm provable at all: see that interface for why a branch nothing can enter
            // is not caution.
            $timeouts = null;
        }

        return PreflightOutcome::of(
            $name,
            $report,
            $lint,
            $preflight->advisory,
            $timeouts,
            $budget,
            $consumed,
            $profileName,
            // Both halves travel as one result, assembled here rather than by whoever renders it. A
            // finding about a migration and a finding about the instance are the same kind of
            // statement, and two documents would make a consumer choose which one is "the" verdict —
            // so the choice is not offered.
            // The lint half's book rides along with its findings: what it hid, so the report does not
            // read as though nothing was hidden, and its stale baseline entries, which under
            // `sqlens.baseline.stale = error` are what stops the deploy.
            // A check that could not answer stands in the result as an undetermined finding of its
            // own, beside what the checks found, or the document has no trace of what held it.
            Result::of([...$escalation->weighed, ...$report->findings(), ...$report->undeterminedGaps($context->driver, $context->connection, $context->profile), ...$escalation->unweighed], $lint->result->suppressed, $lint->result->staleBaselineEntries),
            // `pretend`, because that is what this run did: it lints the pending migrations with
            // Laravel's --pretend and then reads the catalog. The header used to say whatever
            // `sqlens.mode` held, for a run that never consulted it.
            // The seal as the session's last probe proved it, which the timeout read above has just
            // made: the header says what this run's reading rested on, as an audit's does.
            $this->runContext->collect(ReportingCaptureMode::Pretend, $timeouts, $report->describeTimings() ?: null, $consumed, $today, $context->session->sealedBy())
                ->withServerVersions($this->serverVersions($name, $preflight->driver, $preflight->serverVersion))
                // The instance the session opened on, from the identity read the version above came
                // from. No pooler is probed: that probe sets a value on its session, and this one
                // runs moments before a deploy.
                ->withInstance(InstanceTarget::observed($name, $preflight->driver, $preflight->identity)->reported()),
        );
    }

    /**
     * The server this run read, as its header names it: the version the session's server reported,
     * marked when it is newer than the release the rules were measured against, and the pin beside
     * it when the project set one.
     *
     * @return list<ReportedServerVersion>
     */
    private function serverVersions(string $connection, string $driver, ?ServerVersion $version): array
    {
        return ReportedServerVersion::detectedAndPinned(
            $connection,
            $version instanceof ServerVersion ? new MeasuredServerVersion()->headerVersion($this->drivers->resolve($driver), $version, $version->toString()) : null,
            $this->config->get('sqlens.assume_server_version'),
        );
    }

    /** The whole run's time budget: the caller's when it named one, else the configured one. */
    private function budgetMs(?int $requested): int
    {
        if ($requested !== null && $requested > 0) {
            return $requested;
        }

        $configured = $this->config->get('sqlens.preflight.budget_ms');

        return is_int($configured) && $configured > 0 ? $configured : 5_000;
    }

    /**
     * A configured preflight threshold, or the shipped default.
     *
     * Falls back on a value it cannot use rather than refusing the run, and that is the right
     * direction here: a threshold is a tuning knob, not a safety boundary. A preflight that declined
     * to run because somebody typed a string would have turned a typo into a stopped deploy, which
     * is worse than judging by the shipped number. `ConfigValidator` is what tells the project the
     * key is wrong; this is what keeps the gate working while they fix it.
     */
    private function threshold(string $key, int $default): int
    {
        $configured = $this->config->get('sqlens.preflight.'.$key);

        return is_int($configured) && $configured > 0 ? $configured : $default;
    }
}
