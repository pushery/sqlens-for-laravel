<?php

declare(strict_types=1);

namespace Pushery\SQLens\Lint;

use Closure;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Migrations\Migrator;
use Illuminate\Filesystem\Filesystem;
use LogicException;
use Pushery\SQLens\Canonical\CanonicalizationPipeline;
use Pushery\SQLens\Canonical\CanonicalStatement;
use Pushery\SQLens\Canonical\CommentFreeStatement;
use Pushery\SQLens\Canonical\EmptyCreates;
use Pushery\SQLens\Canonical\Extensions\CanonicalExtensionRegistry;
use Pushery\SQLens\Canonical\RawStatement;
use Pushery\SQLens\Canonical\Stages\StatementSplitter;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementOrigin;
use Pushery\SQLens\Canonical\StatementPart;
use Pushery\SQLens\Capture\CaptureConnectionResolver;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Capture\CaptureFindingCatalog;
use Pushery\SQLens\Capture\CaptureFindingCollector;
use Pushery\SQLens\Capture\CaptureResult;
use Pushery\SQLens\Capture\CaptureRun;
use Pushery\SQLens\Capture\CaptureSection;
use Pushery\SQLens\Capture\MigrationPaths;
use Pushery\SQLens\Capture\MigrationsTable;
use Pushery\SQLens\Capture\PendingMigration;
use Pushery\SQLens\Capture\PendingMigrationResolver;
use Pushery\SQLens\Capture\PendingResolution;
use Pushery\SQLens\Capture\PendingSkipReason;
use Pushery\SQLens\Capture\SessionGuard;
use Pushery\SQLens\Capture\Shadow\GuardDecision;
use Pushery\SQLens\Capture\Shadow\ShadowNoteRecorder;
use Pushery\SQLens\Capture\Shadow\ShadowSweepRecorder;
use Pushery\SQLens\Capture\SingleFileFailure;
use Pushery\SQLens\Capture\SingleFileResolver;
use Pushery\SQLens\Categories\Category;
use Pushery\SQLens\Categories\CategoryFilter;
use Pushery\SQLens\Categories\CategorySelection;
use Pushery\SQLens\Config\ConfigIgnoreReferences;
use Pushery\SQLens\Config\ConfigViolation;
use Pushery\SQLens\Config\RuleIdReference;
use Pushery\SQLens\Config\RuleIdValidator;
use Pushery\SQLens\Console\ExitCode;
use Pushery\SQLens\Console\ExitCodeResolver;
use Pushery\SQLens\Contracts\AcceptsRunClock;
use Pushery\SQLens\Contracts\Captor;
use Pushery\SQLens\Contracts\Driver;
use Pushery\SQLens\Contracts\DriverCanonicalization;
use Pushery\SQLens\Contracts\Rule;
use Pushery\SQLens\Contracts\StatisticsDependent;
use Pushery\SQLens\Deploy\DebtContext;
use Pushery\SQLens\Deploy\DebtEntry;
use Pushery\SQLens\Deploy\DebtLedger;
use Pushery\SQLens\Deploy\DebtLedgerRefusal;
use Pushery\SQLens\Deploy\DebtMode;
use Pushery\SQLens\Deploy\DebtOrigin;
use Pushery\SQLens\Deploy\DebtReconciliation;
use Pushery\SQLens\Deploy\DebtRegistrar;
use Pushery\SQLens\Deploy\DebtState;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Capture\DriverCaptorFactory;
use Pushery\SQLens\Drivers\DriverManager;
use Pushery\SQLens\Drivers\DriverResolutionFailure;
use Pushery\SQLens\Drivers\DriverResolutionReason;
use Pushery\SQLens\Drivers\EffectiveConnectionConfig;
use Pushery\SQLens\Drivers\EngineIdentity;
use Pushery\SQLens\Drivers\MeasuredServerVersion;
use Pushery\SQLens\Drivers\ServerVersionFloor;
use Pushery\SQLens\Engine\ResolvedServerVersion;
use Pushery\SQLens\Engine\ServerVersionResolver;
use Pushery\SQLens\Exceptions\UnreadableBaseline;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Findings\Location;
use Pushery\SQLens\Findings\LocationKind;
use Pushery\SQLens\Findings\Result;
use Pushery\SQLens\Findings\UndeterminedReason;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Levels\LevelGate;
use Pushery\SQLens\ProjectPath;
use Pushery\SQLens\Reporting\Baseline\BaselineEntry;
use Pushery\SQLens\Reporting\Baseline\BaselineFile;
use Pushery\SQLens\Reporting\Baseline\BaselineRuleIds;
use Pushery\SQLens\Reporting\Baseline\ConfiguredBaseline;
use Pushery\SQLens\Reporting\Baseline\EmittableIds;
use Pushery\SQLens\Reporting\Baseline\FindingFingerprint;
use Pushery\SQLens\Reporting\Baseline\StaleBaselinePolicy;
use Pushery\SQLens\Reporting\CaptureMode as ReportingCaptureMode;
use Pushery\SQLens\Reporting\ConfigRunContextCollector;
use Pushery\SQLens\Reporting\ReportedServerVersion;
use Pushery\SQLens\Reporting\RunContext;
use Pushery\SQLens\Reporting\Suppression\AnnotationSuppressionSource;
use Pushery\SQLens\Reporting\Suppression\BaselineScope;
use Pushery\SQLens\Reporting\Suppression\SuppressionCandidate;
use Pushery\SQLens\Reporting\Suppression\SuppressionResolver;
use Pushery\SQLens\Reporting\VersionSource;
use Pushery\SQLens\Rules\RuleRegistry;
use Pushery\SQLens\Rules\StabilityGate;
use Pushery\SQLens\Rules\Suite;
use Pushery\SQLens\Rules\VersionRuleGate;
use Pushery\SQLens\ServerVersion;
use Pushery\SQLens\Subjects\CaptureMode;
use Pushery\SQLens\Subjects\FoundSubjects;
use Pushery\SQLens\Subjects\MigrationDirection;
use Pushery\SQLens\Subjects\SubjectContext;
use Pushery\SQLens\Today;
use Pushery\SQLens\Tools\MissingToolNotice;
use Pushery\SQLens\Tools\Squawk\SquawkContribution;
use Pushery\SQLens\Tools\Squawk\SquawkTool;
use Pushery\SQLens\Tools\ToolDiagnostic;
use Pushery\SQLens\Tools\ToolFindingGate;
use Pushery\SQLens\Tools\ToolLocator;
use Pushery\SQLens\Tools\UnverifiableToolPrefixes;
use Throwable;
use WeakMap;

/**
 * The lint suite's spine: it drives one run from a connection and a set of migration
 * paths to a three-valued result, a reproducibility header, and an exit code — the
 * whole pipeline (pending resolution → capture → canonicalization → rules → findings)
 * wired into one pass, so the console command stays a thin translation of options in
 * and a report out.
 *
 * It refuses to guess and it never greens silently: an unsupported engine stops the
 * run with a named failure and the misconfiguration exit (not a finding, because
 * nothing was linted), an unresolvable pending set becomes a single `LINT.SKIPPED.*`
 * undetermined finding (never an empty pass read as clean), and every migration the
 * capture could not conclude leaves an undetermined finding that colors the verdict.
 *
 * It knows no concrete driver — the captor and the driver's rules arrive through the
 * factory and the driver contract — so the console layer stays driver-free.
 */
final readonly class LintRunner implements LintRuns
{
    public function __construct(
        private Application $app,
        private DriverManager $drivers,
        private DriverCaptorFactory $captors,
        private DatabaseManager $database,
        private Migrator $migrator,
        private ServerVersion $versions,
        private ServerVersionResolver $versionResolver,
        private ConfigRunContextCollector $contextCollector,
        private ExitCodeResolver $exitCodes,
        private Repository $config,
        private ToolLocator $toolLocator,
        private SquawkContribution $squawk,
        private CanonicalExtensionRegistry $extensions,
    ) {}

    /**
     * Run the lint suite over a connection, or the resolved default, capturing the
     * pending migrations found under the given paths. A null path list means "the
     * application's registered migration paths" — the console layer cannot name a
     * database class to discover them, so that resolution lives here.
     *
     * @param  list<string>|null  $migrationPaths
     * @param  list<string>  $files  the migration files this run judges instead of the pending set — the DB-free fast path, and empty means the pending set
     * @param  list<string>|null  $categories  category values to scope to (null = the config's, empty = all)
     * @param  bool  $applyBaseline  whether to suppress against the configured baseline; the baseline command turns this OFF, because it is WRITING that baseline and must see every finding, not the ones the previous baseline already accepted (config and annotation suppression still apply — those findings are handled by other means and need no baselining)
     * @param  bool|null  $includeVendorMigrations  whether a migration discovered inside `vendor/` is enumerated. Null reads `sqlens.security.include_vendor_migrations`, which is what every ordinary caller wants. `sqlens:predeploy` passes TRUE and does not read the config, because a package's migration really does run during a deploy and really can take a lock — see PreflightService for that reasoning. A caller that named its paths gets them unfiltered regardless.
     * @param  list<Finding>  $crossSuiteFindings  what the AUDIT half of the same security run reported, so the cross-source dedupe can see the catalog side this pass does not produce. Empty for every caller that runs the lint suite on its own, which is the honest answer there: a lone lint run has no catalog half, and a layer that hides a migration finding on its behalf would be hiding it for nobody
     */
    public function run(?string $connection, ?array $migrationPaths, CaptureMode $mode, ?string $assumeServerVersion = null, ?int $level = null, ?array $categories = null, bool $applyBaseline = true, ?bool $strictTools = null, array $files = [], ?GuardDecision $guard = null, bool $roundtrip = false, ?DebtMode $debt = null, ?bool $includeVendorMigrations = null, array $crossSuiteFindings = []): LintOutcome
    {
        // The session bound belongs to the RUN, not to the connection — and the connection
        // is the HOST APPLICATION's, which under Octane, a queue worker or a test suite
        // outlives this call. Every exit from the run below goes through this finally, so a
        // skip, an unsupported engine and a thrown error all put the session back. Leaving
        // the bound behind would make an unrelated query fail later for a reason the
        // application never chose: harm from the mechanism that exists to prevent harm.
        // Carried by reference rather than on a property: this class is readonly, and that
        // is worth keeping — a runner that accumulated state between runs is a different
        // and worse thing than one that hands its cleanup back out.
        $release = null;

        try {
            return $this->runBounded($release, $connection, $migrationPaths, $mode, $assumeServerVersion, $level, $categories, $applyBaseline, $strictTools, $files, $guard, $roundtrip, $debt, $includeVendorMigrations, $crossSuiteFindings);
        } finally {
            if ($release instanceof Closure) {
                $release();
            }
        }
    }

    /**
     * The run itself. Private because the session bound above must not be bypassable: a
     * caller that reached this directly would leave the host connection altered.
     *
     * @param  Closure|null  $release  set to the session restorer once one is owed
     * @param  list<string>|null  $migrationPaths
     * @param  list<string>  $files
     * @param  list<string>|null  $categories
     * @param  list<Finding>  $crossSuiteFindings  the audit half's visible findings, when a security run brought them
     */
    private function runBounded(?Closure &$release, ?string $connection, ?array $migrationPaths, CaptureMode $mode, ?string $assumeServerVersion = null, ?int $level = null, ?array $categories = null, bool $applyBaseline = true, ?bool $strictTools = null, array $files = [], ?GuardDecision $guard = null, bool $roundtrip = false, ?DebtMode $debt = null, ?bool $includeVendorMigrations = null, array $crossSuiteFindings = []): LintOutcome
    {
        $connectionName = $this->connectionName($connection);
        // The run's clock, read once, here — and "here" is load-bearing rather than tidy. A day read
        // wherever it is needed is several readings, so a run that crosses midnight would judge a
        // support window on one calendar day and an expired debt acknowledgment on another, inside
        // one report, with nothing saying which side either was on.
        //
        // Created before the first `buildContext()` below, because the header names it too: a second
        // reading for the header would be the same defect between the report and the rules rather
        // than between two rule families.
        $today = Today::fromClock();
        // Whether somebody named these paths, decided before the coalesce below overwrites the
        // evidence. `--path` and `sqlens.migration_paths` are a person saying "these", and a run
        // that silently dropped part of what they named would make the argument advisory. Only
        // paths the run discovered on its own can be filtered.
        $pathsWereNamed = $migrationPaths !== null || $this->configuredMigrationPaths() !== null;

        // Path resolution: the --path flag (a non-null argument) wins; else the
        // configured `migration_paths` when a project set them; else the application's
        // registered paths. One precedence, no value threaded twice.
        $migrationPaths ??= $this->configuredMigrationPaths() ?? $this->defaultMigrationPaths();

        // One anchor for all three sources: a relative path is the project root's, as Laravel's own
        // `migrate --path` reads it, never the directory `artisan` happened to be started from.
        $migrationPaths = array_map(
            fn (string $path): string => ProjectPath::anchored($path, $this->projectRoot()),
            $migrationPaths,
        );

        // Null means "read the config"; a caller that passes a bool has a reason and carries it
        // (PreflightService does). Named paths win over both — see above.
        $includeVendorMigrations = $pathsWereNamed || ($includeVendorMigrations
            ?? $this->config->get('sqlens.security.include_vendor_migrations') === true);

        // ────────────────────────────────────────────────────────────────────────────────────
        // The connect the run already makes, moved above the one banner read instead of 180 lines
        // below it.
        //
        // The banner is still acquired exactly once and threaded from here — that has not changed
        // and must not. What changed is that it now reads a handle that EXISTS. Laravel's
        // connection is lazy, so on a freshly started process nothing had opened it yet and this
        // read returned null every time: on MySQL that made `EngineIdentity` refuse the run
        // outright ("Nothing was checked"), correctly, because a `mysql` driver key really can be
        // a MariaDB and a null banner really is no proof. Measured against a reachable MySQL 8.4
        // whose connection answers 8.4.10 from a query one line later.
        //
        // This is not a new connection. `boundSourceSession()` opened exactly this one, on exactly
        // this branch, unconditionally — it has moved, not appeared. And it moved earlier, so the
        // session budget is applied from a sooner point rather than a later one.
        //
        // It also closes the handle-replacement window structurally. The old comment below warned
        // that forcing the connection open between the read and the check could REPLACE the PDO,
        // so a second read would answer where the first did not; the answer at the time was to
        // freeze the first (null) value and let the check use it. That is backwards — the stale
        // header was the defect, not the more accurate check — and it is what produced this bug.
        // With the force now happening before the only read, there is no interval left in which
        // two reads could disagree.
        //
        // Three guards on it, and each one is load-bearing:
        //
        //  - `$file === null`: the single-file fast path returns before any of this and must stay
        //    connectionless. A test counts ATTEMPTS with a spy, so a regression here is red rather
        //    than quiet.
        //  - a driver this build supports: opening a `sqlite` connection creates the file, and
        //    sqlite is a reserved non-goal engine that is refused a few lines below anyway. Read
        //    from the configuration, which needs no connection to answer.
        //  - a failed connect is swallowed: an unreachable server is named by the pending
        //    resolver as `ConnectionUnreachable`, which is the specific and actionable answer.
        //    Crashing here would replace it with a stack trace.
        $connected = $files === [] && $this->openSource($connectionName);

        // The server version is resolved once — flag → config → detected → undetermined —
        // and drives both the header (which version, from where) and rule activation.
        // Acquired once, here, and threaded from here on — never read a second time inside the
        // findings block.
        //
        // BETWEEN the open above and this line there is deliberately nothing. The session bounding
        // that used to sit here comes after, and the order is not cosmetic: `SessionGuard` runs
        // statements, and a statement can make Laravel RECONNECT — replacing the handle and with it
        // the banner. Measured while building this change: with the bounding in between, a test
        // that injects a MariaDB banner through `setPdo()` had it silently swapped for the real
        // 8.4.10, and three arms that exist to prove the MariaDB fence went green over a fence that
        // was no longer being tested. The old comment further down warned about exactly this
        // replacement; it was right about the mechanism and applied it at the wrong end.
        $banner = $this->detectedBanner($connectionName);

        if ($connected) {
            // Bound the SOURCE session now — still long before the pending resolution issues its
            // first catalog query. A lint run may point at a production connection, and an
            // unbounded catalog read can sit behind a lock indefinitely, which is the exact harm
            // "primum non nocere" forbids.
            $release = $this->boundSourceSession($connectionName);
        }
        $resolvedVersion = $this->resolveVersion($connectionName, $assumeServerVersion, $banner);
        $activeLevel = $this->resolveLevel($level);
        $selectedCategories = $this->resolveCategories($categories);
        $categoryFilter = new CategoryFilter($selectedCategories);
        $activeCategories = array_map(static fn (Category $category): string => $category->value, $selectedCategories);

        $strict = $this->resolveStrictTools($strictTools);

        // A baseline that cannot be READ stops the run here, before the engine is resolved, for the
        // reason the paragraph below gives: the file is the project's own. The refusal carries the
        // reason rather than a finding, as an unsupported engine's does, so every caller ends on the
        // misconfiguration exit with the file named. Thrown out of the run instead, it would reach only
        // the callers that catch it, and every other one would end on Laravel's exit 1, which reads as
        // findings above the gate, or answer an MCP client with a generic error.
        try {
            $baselineViolations = $applyBaseline ? $this->baselineViolations() : [];
        } catch (UnreadableBaseline $failure) {
            return $this->unreadableBaseline($failure, $this->buildContext($connectionName, $today, $mode, $resolvedVersion, $activeLevel, 0, 0, $activeCategories, [], $strict, $roundtrip, guard: $guard), $connectionName);
        }

        // Before the engine is resolved, and that placement is the whole point. An id in a baseline
        // that names no rule suppresses nothing while looking set, and — unlike an ignore list — it
        // cannot be noticed from the output: an entry matching nothing produces exactly what a
        // matching entry produces once the code is fixed. The audit half has refused this since the
        // check was written; the lint half did not, and both halves reading the same file made the
        // difference invisible.
        //
        // Placed here rather than behind the driver because a broken baseline is a fact about the
        // PROJECT's own files, true whatever engine the connection points at — and because a check
        // that sits behind an engine refusal is a check no test on an unsupported engine can reach,
        // which is exactly how the previous attempt at this ended up vacuous.
        // The ignore list is checked whatever the baseline flag says: the two are different files
        // answering different questions, and `--no-baseline` is an exit from the baseline, not a
        // license to stop reading `sqlens.ignore`.
        //
        // Kept apart by the file each list came from, because the refusal names that file: an
        // ignore-list typo explained with the baseline's sentence sends a reader to the wrong file.
        $configViolations = [
            'baseline' => $baselineViolations,
            'sqlens.ignore' => $this->ignoreViolations(),
        ];

        if ($configViolations['baseline'] !== [] || $configViolations['sqlens.ignore'] !== []) {
            $configured = EffectiveConnectionConfig::driverForConnection($this->config, $connectionName);

            return $this->refusedConfig(
                $configViolations,
                $this->buildContext($connectionName, $today, $mode, $resolvedVersion, $activeLevel, 0, 0, $activeCategories, [], $strict, $roundtrip, guard: $guard),
                $connectionName,
                is_string($configured) && $configured !== '' ? $configured : 'unknown',
                $strict,
                $resolvedVersion,
            );
        }

        // An unsupported engine is a named stop before anything is captured — the
        // misconfiguration exit, and a message rather than per-migration noise.
        $driver = $this->drivers->resolve($connectionName);

        if ($driver instanceof DriverResolutionFailure) {
            // No tool versions in this header, and not for lack of asking: an engine SQLens does
            // not support has no tool with jurisdiction over it, so there is nothing to name.
            return $this->unsupported($driver, $this->buildContext($connectionName, $today, $mode, $resolvedVersion, $activeLevel, 0, 0, $activeCategories, [], $strict, $roundtrip, guard: $guard), $connectionName);
        }

        // Hand the run's day to the driver, so the rules it builds judge on the same reading the
        // header names. The `instanceof` is the whole reason this is a separate interface rather than
        // a parameter on `Driver::rules()`: two of that method's five callers only ENUMERATE rules
        // and have no run at all, and a required parameter would make them invent a date — inside an
        // artifact compared against a golden file. A third-party driver without the interface is not
        // degraded either; it keeps the documented fallback of one reading per `rules()` call.
        if ($driver instanceof AcceptsRunClock) {
            $driver = $driver->withRunClock($today);
        }

        // The external tools, diagnosed once and only those with jurisdiction over this driver:
        // an available tool's version reaches the header, a missing one becomes a named result
        // (never a silent loss of rules), and — when the run is strict — a fixable absence fails
        // it. A tool that could never have spoken here is absent from all three, because naming
        // it would state a loss the project does not have and, under a strict profile, fail its
        // build for an install that could not have helped.
        //
        // Diagnosed after the driver is known, therefore: reading it earlier would have meant
        // filtering later, at each of the three consumers, and two of them would eventually be
        // one consumer too few.
        $diagnostics = $this->toolLocator->diagnoseFor($driver->key());
        $toolVersions = $this->toolVersions($diagnostics);

        // The supported-version floor, decided once — late enough that the driver, which
        // declares the floor, is known; early enough to reach both the run header above the
        // findings and the notice among them.
        //
        // Not a refusal and not a misconfiguration. A qualified report is worth more than no
        // report, and the misconfiguration path skips the reporter entirely — refusing here
        // would take the findings away from precisely the users least able to judge them for
        // themselves.
        $floorFailure = $this->floorFailure($driver, $resolvedVersion, $banner, $this->configuredPin($assumeServerVersion));

        // The filter axes, in a deterministic order: the level gate first, then the
        // category filter over what level admitted, then the stability gate over what
        // category kept, then the version gate. The active/hidden counts and the active
        // categories reach the header — a level-hidden rule is counted, never a silent pass.
        $gate = new LevelGate(Level::from($activeLevel));
        // Filtered to the LINT suite, symmetrically to what the audit runner does with its own.
        // Without this the registry carries every rule the driver ships, and an audit-only rule
        // then reaches the version gate here: the first one with a version window turned up in a
        // lint run as a version-undetermined finding about a rule that could never have produced
        // a verdict from migration text. It also over-counted `active_rules` in the header by
        // every audit rule, so a lint report claimed to have applied checks it never asked.
        // `rules()` is an iterable, so it is materialized before filtering rather than assumed to
        // be an array — a driver may yield them.
        $registry = RuleRegistry::fromRules(array_values(array_filter(
            [...$driver->rules()],
            static fn (Rule $rule): bool => in_array(Suite::Lint, $rule->suites(), true),
        )));

        // The maturity axis, and the only one whose EMPTY default is the strict reading:
        // an unconfigured stability list admits stable rules only. That is the versioning
        // promise made operative — without it, a rule added in a minor starts failing a
        // pipeline over code nobody touched, which is a breaking change wearing a patch
        // number.
        $stabilityGate = StabilityGate::fromConfig($this->config->get('sqlens.stability'));
        $leveledAndScoped = $stabilityGate->apply($categoryFilter->apply($gate->active($registry)));

        // An external tool's verdicts pass the same level and category gates, through the same two
        // objects rather than a second reading of the run's settings.
        $toolGate = new ToolFindingGate($gate, $categoryFilter);

        // The version axis, last and three-valued: a rule outside a known version's
        // window produces no finding; under an unknown version a version-independent rule
        // still runs, while a version-dependent one becomes an undetermined finding
        // (emitted below) — never a silent skip and never a guess against a default.
        $versionGate = new VersionRuleGate($resolvedVersion->version);
        $activeRules = $versionGate->active($leveledAndScoped);
        $versionUndeterminedRules = $versionGate->undetermined($leveledAndScoped);

        // The statistics axis (use_statistics): a rule that reasons about the server's
        // table statistics cannot conclude from the migration text alone. With
        // statistics on but no reader in this build, it is a named undetermined; with
        // statistics off, it does not run at all. Either way it is pulled out of the set
        // the collector evaluates — a rule that needs a reading it cannot get must never
        // silently pass. Both are separate from the active count, exactly like the
        // version-undetermined rules.
        $useStatistics = $this->config->get('sqlens.use_statistics') === true;
        $statisticsUndeterminedRules = $useStatistics
            ? array_values(array_filter($activeRules, static fn (Rule $rule): bool => $rule instanceof StatisticsDependent))
            : [];
        $activeRules = array_values(array_filter($activeRules, static fn (Rule $rule): bool => ! $rule instanceof StatisticsDependent));

        // Hidden is everything this run did not apply, not only what the level gate held back.
        //
        // It used to be `count($gate->hidden($registry))`, which counts one of the four axes. A run
        // narrowed by `--category`, or one whose rules fell outside the server's version window,
        // reported those rules as neither active nor hidden — so `active-rules=7 hidden-rules=0`
        // appeared over a registry of 40, and the header's own purpose (how much of the rule set
        // this run actually applied) was answered wrongly by a number that looked precise.
        //
        // Defined as total-minus-active so the two suites cannot drift: the audit says the same
        // thing with the same arithmetic, and `active + hidden == registered` is an invariant a
        // test can hold both of them to. Why each rule is missing is not lost — the version gate
        // and the statistics axis each report their own named undetermined finding.
        $context = $this->buildContext($connectionName, $today, $mode, $resolvedVersion, $activeLevel, count($activeRules), count($registry->all()) - count($activeRules), $activeCategories, $toolVersions, $strict, $roundtrip, $floorFailure, $guard, $driver);

        // The resolved version rides into the rule context — the detected version or the
        // pin alike, or a named "could not determine". A rule branches only on the version
        // itself, never on its source, so a pin and a live read produce the same verdict
        // (the determinism the pin exists to guarantee); the source travels only so a
        // version-windowed data source can report the run's own reason for having none.
        $subjectContext = $this->captors->subjectContextFor($driver->key())->withResolvedServerVersion($resolvedVersion);

        // Strict tool mode: a tool the platform can run but that is not installed fails
        // the run before any capture — a green CI without it would just be a run with
        // fewer rules. The missing tools are still named as findings, and the exit is
        // the misconfiguration code. A platform with no build for the tool never trips
        // this (it is a documented degradation, not a fixable absence).
        if ($strict && $this->hasStrictFailure($diagnostics)) {
            return $this->strictToolStop($diagnostics, $connectionName, $subjectContext, $context);
        }

        // The mode decides the SOURCE of the SQL and nothing else: pretend collects it
        // without executing, shadow executes for real against a throwaway database.
        // Everything after this point — canonicalization, rules, gates, suppression,
        // the reporter — is the same code either way.
        //
        // A shadow capture reports what its orphan sweep did, and what its setup said for a person
        // (a refusal's detail, a dump directive it did not replay), through these recorders, because
        // the capture run it returns has passed through decorators that build new runs.
        $sweepRecorder = new ShadowSweepRecorder;
        $noteRecorder = new ShadowNoteRecorder;

        // A pretend capture is handed the version the run reasons about. Laravel's MySQL grammar
        // asks the connection for it to declare some columns, and a run without a connection has
        // nothing else to answer with.
        $captor = $mode === CaptureMode::Shadow && $guard instanceof GuardDecision
            ? $this->captors->shadow($connectionName, $guard, $roundtrip, $sweepRecorder, $noteRecorder)
            : $this->captors->pretend($connectionName, $resolvedVersion->version?->toString());

        // A driver the manager supports but the factory has no capture wiring for
        // (a registered third-party without a formatter) is the same named stop.
        if (! $captor instanceof Captor) {
            return $this->unsupported($captor, $context, $connectionName);
        }

        // The subject source is the only thing the fast path changes: a single --file
        // migration instead of the pending set. A file that does not resolve to a
        // migration is a named misconfiguration, never a silent empty run.
        if ($files !== []) {
            $subjects = [];

            foreach ($files as $index => $named) {
                $single = $this->resolveSingleFile($named, $migrationPaths, $connectionName);

                // The first failure ends the run, rather than linting the rest and mentioning it.
                // A run that silently judged three of four files and exited 2 would leave the
                // reader with a report whose denominator is wrong — and this is a misconfiguration,
                // which is a thing to fix before running, not a partial result to interpret.
                if ($single instanceof SingleFileFailure) {
                    return $this->fileMisconfiguration($single, $named, $context, $connectionName);
                }

                // Numbered in the order they were named. The pending path numbers by migration
                // name; here the caller's order is the only one there is, and a pre-commit hook
                // hands them over in the order git staged them.
                $subjects[] = $single->withOrderIndex($index);
            }

            $resolution = PendingResolution::resolved($subjects);
        } else {
            // The source session was opened and bounded at the top of this method ,
            // before the banner read that needs the handle. It used to happen here, and here was
            // 180 lines too late for the one value that depends on it.

            // The first point at which the engine can be identified, and the last one before any
            // rule reasons about it. Laravel's connection is lazy, so every earlier anchor sees
            // no banner at all — one of them was tried, and it would have refused the run for
            // every healthy MySQL user, from the check meant to protect them.
            //
            // A refusal here is deliberate and is not a new decision: the shipped message already
            // says "Nothing was checked", which is only true if nothing runs. MariaDB answers
            // Laravel's `mysql` driver without sharing MySQL 8.4 semantics, so every rule below
            // would produce advice that is confident, specific and about the wrong product. Still
            // before `resolvePending()`'s first catalog query, before the capture, and before any
            // shadow database is created. The banner acquired at the TOP, threaded — never read a
            // second time here.
            //
            // This called `detectedBanner()` again and it was wrong, measurably: between that
            // first read and this line the run forces the connection open, and forcing it can
            // REPLACE the handle. The header then reported one server and this check judged
            // another, out of one run. Proven with a connection whose PDO reported a MariaDB
            // banner: the header showed 5.5.5 and the check saw the real 8.4.10, so it refused
            // nothing and a MariaDB user would have received a full report of MySQL verdicts.
            //
            // The rule is already written three hundred lines above, for the floor. It applies
            // here for the same reason and was broken by the later wiring.
            // Only when a connection was really opened. Without one there is no evidence about the
            // engine at all, and "we could not reach the server" is both more specific and more
            // actionable than "we could not confirm the driver" — the pending resolver names it as
            // `ConnectionUnreachable`, so the absence is still reported, once, by its own name.
            $engine = $connected ? new EngineIdentity()->check($driver, $banner) : null;

            if ($engine instanceof DriverResolutionFailure) {
                // No release here. `run()` restores in a `finally` around this whole call, so
                // doing it again would restore the same snapshot twice — harmless today and only
                // because `SessionGuard::restore()` happens to be idempotent, which is not a
                // property this path should be relying on. The type checker found it the moment
                // `$release` stopped being nullable at this point.
                return $this->unsupported($engine, $context, $connectionName);
            }

            $resolution = $this->resolvePending($connectionName, $migrationPaths, $includeVendorMigrations);

            if (! $resolution->isResolved()) {
                return $this->skipped($resolution, $connectionName, $migrationPaths, $subjectContext, $context);
            }
        }

        // The DENOMINATOR, attached before anything is judged. Every count the report prints is a
        // numerator, and a numerator alone cannot separate "nothing was wrong" from "almost nothing
        // was read" — the state a consuming project met when `--path=database/migrations` read one
        // directory level (Laravel's own `getMigrationFiles()` globs `*_*.php`, not a tree) and
        // reported a clean run over 32 of 330 migrations.
        //
        // It is the resolved set rather than the discovered one, so it is the number of migrations
        // this run actually judged. Both the `--file` fast path and the pending path arrive here,
        // and each states its own.
        $context = $context->withSubjectCount(count($resolution->migrations));

        $run = $captor->capture($resolution->migrations, CaptureSection::Up);

        // Kept for the outcome. Six of this method's seven exits are failure paths with no capture
        // at all, and null is the right answer there rather than a missing one — so only the exit
        // that has a run carries these out.
        $pendingFiles = array_map(
            static fn (PendingMigration $migration): string => $migration->file,
            $resolution->migrations,
        );
        // Handed on whole rather than flattened to SQL. A `CapturedStatement` already carries
        // `canonicalSql`, `statementKind` and `targets` — so a caller asking "which tables need an
        // exclusive lock" reads the answer this run produced instead of parsing the SQL again and
        // risking a different one. Flattening here would throw that away and force a second
        // parser over the same SQL, which the single canonicalization exists to rule out.
        $pendingStatements = $run->statements();
        // Complete when every pending migration's `up()` was captured, the only case in which the
        // statements above are all the deploy will run.
        $capturedUp = [];

        foreach ($run->results as $captured) {
            if ($captured->section === CaptureSection::Up && $captured->isPass()) {
                $capturedUp[$captured->file] = true;
            }
        }

        $pendingStatementsComplete = array_all($pendingFiles, static fn (string $file): bool => isset($capturedUp[$file]));
        $canonicalization = $this->extensions->forDriver($driver->key());
        $pendingSyntax = $canonicalization instanceof DriverCanonicalization ? $canonicalization : null;
        $pendingCreatedUncaptured = $this->createdUncaptured($run, $pendingSyntax, $subjectContext);
        $pendingDoBlockPrivileges = $this->declaredDoBlockPrivileges($run);
        $findings = $this->collector()->collect($run, $activeRules, $subjectContext, $this->projectRoot());

        // A category filter that removed every rule is not a clean run — it checked
        // nothing. Named as undetermined so an accidentally over-narrow scope is
        // visible, never a false green. (The level axis reports its effect through
        // the hidden-rule count instead; this guard is the category filter's.)
        if ($categoryFilter->isActive() && $activeRules === []) {
            $findings[] = $this->noActiveRulesFinding($activeCategories, $connectionName, $subjectContext);
        }

        // The mirror image, and the one the principle was written for: rules but no SUBJECTS. The
        // resolution succeeded — nothing is pending — so no skip reason applies and the run walks
        // the whole pipeline over an empty set, producing a clean report in every format.
        //
        // Measured in a consuming project: 56 migrations in the directory, 0 read, exit 0. `--path`
        // lints the PENDING set, and nothing is pending on a database that has been migrated, which
        // is every developer machine after `migrate` and every pipeline that lints after its
        // migration step — that is, precisely where the check is most likely to be hung.
        //
        // Kept out of the `--file` path by construction: that one resolves every named file, or
        // returns a named misconfiguration, before reaching here — so its subject set is empty only
        // if the caller named nothing, and then this is the pending path.
        if ($resolution->migrations === []) {
            $findings[] = $this->noMigrationsReadFinding($connectionName, $migrationPaths, $subjectContext);
        }

        // The rule ids the migrations' own `#[SqlensIgnore]` annotations name. Reachable only here,
        // after capture: an annotation is read by reflection off a LOADED migration class, so
        // nothing earlier in the run can see one.
        $annotationReferences = $this->annotationReferences($run);

        $findings = [
            ...$findings,
            ...$this->annotationNotices($annotationReferences, $subjectContext),
            ...$this->deprecatedSuppressionNotices($annotationReferences, $subjectContext),
            ...$this->undescribedToolRuleNotices($annotationReferences, $subjectContext),
        ];

        // A pin that disagreed with the connected server is its own finding — the
        // result reflects the pin, not the live instance, and that drift is reported.
        if ($resolvedVersion->hasSkew()) {
            $findings[] = $this->skewFinding($resolvedVersion, $connectionName, $subjectContext);
        }

        // A pin that could not be read is a configuration fault, and it is reported
        // whether or not any rule happened to need the version. Without this the run
        // says "unknown" — the same thing it says when nothing was pinned — so a
        // project could keep believing it audits against a fixed version for as long as
        // nobody reads the header closely.
        if ($resolvedVersion->unreadablePin !== null) {
            $findings[] = $this->unreadablePinFinding($resolvedVersion->unreadablePin, $connectionName, $subjectContext);
        }

        // The floor, decided far above, reported here — among the findings, after they were
        // produced. That placement is the whole of the decision: the run continues, says
        // unmistakably what its verdicts are worth, and lets the reader act on them anyway.
        // Refusing instead would take a qualified report away from exactly the readers least
        // able to qualify it themselves.
        if ($floorFailure instanceof DriverResolutionFailure) {
            $findings[] = $this->belowFloorFinding($floorFailure, $resolvedVersion->source, $connectionName, $subjectContext);
        }

        // In the non-strict path a missing tool is not an error but is never silent:
        // each one is a named undetermined finding saying what it would have added, so
        // the run reports "fewer rules ran" instead of running fewer without saying so.
        foreach ($diagnostics as $diagnostic) {
            if ($diagnostic->isMissing()) {
                $findings[] = $this->missingToolFinding($diagnostic, $connectionName, $subjectContext);
            }
        }

        // A version-dependent rule under an unknown server version is neither a pass nor
        // a silent skip: it becomes an undetermined finding under the rule's own id,
        // naming that the version could not be determined and pointing at the pin — so a
        // fast-path run reports exactly what it could not check, never drops it.
        foreach ($versionUndeterminedRules as $rule) {
            $findings[] = $this->versionUndeterminedFinding($rule, $resolvedVersion, $connectionName, $subjectContext);
        }

        // A statistics-dependent rule, run with statistics on but no reader available,
        // reports what it could not check under its own id — never a quiet drop.
        foreach ($statisticsUndeterminedRules as $rule) {
            $findings[] = $this->statisticsUnavailableFinding($rule, $connectionName, $subjectContext);
        }

        // What the external tool adds, folded in here — after the rules produced their own
        // verdicts and before suppression touches anything.
        //
        // Before suppression because de-duplication has to happen first: a baseline written from
        // findings that were about to be merged would pin the duplicates, and every later run
        // would then carry an entry for a finding that no longer exists in that shape.
        //
        // After the rules because the merge is one-directional. The run's own findings are what
        // they were with the tool and without it; the tool can confirm one and it can add its
        // own, and it can do nothing else. A machine with the binary installed must not gate
        // differently from one without it.
        foreach ($diagnostics as $diagnostic) {
            if ($diagnostic->tool instanceof SquawkTool) {
                $findings = $this->squawk->contribute($findings, $run, $diagnostic, $resolvedVersion, $subjectContext, $toolGate, $files !== []);
            }
        }

        // The debt pass runs here — after the rules and the tool contribution, before suppression,
        // and after every early return above.
        //
        // After the early returns is not an accident of placement. A run that was SKIPPED (no
        // pending migrations), refused (unsupported engine), or stopped on a missing strict tool
        // produced no findings — so it owes no debts — and reconciling a ledger against an empty
        // set would report every recorded entry as settled. A recording run in that state would
        // then EMPTY the account, on the strength of having looked at nothing. The account is only
        // consulted by a run that actually linted.
        //
        // Before suppression on purpose: a debt finding is a finding. It goes through the same
        // baseline, the same config ignore list, the same gates and the same deterministic order as
        // every other one. A pass that appended after `Result::of()` would have to rebuild that
        // pipeline, the second copy would drift from the first, and both halves would stay green
        // while a suppressed debt finding came through anyway.
        $findings = [...$findings, ...$this->debtFindings($debt, $findings, $registry->all(), $driver->key(), $subjectContext, $files !== [], $today)];

        // A configured baseline whose file is not there. Appended here, with the debt notices and
        // before suppression, for the same reason they are: it is a finding, and a finding that
        // bypassed the suppression chain would be a second pipeline that drifts from the first.
        //
        // It cannot be suppressed by the missing baseline, which would make it useless — there is
        // nothing in an absent file to accept it with.
        $findings = [...$findings, ...$this->baselineAbsenceNotice($subjectContext)];

        // What the shadow run's orphan sweep did on the server, with the other notices and before
        // suppression for the same reason: the databases it removed, those it could not remove, or
        // that it could not look. A lint run that drops databases says so in its own report.
        $sweepNotice = ShadowSweepNotice::for($sweepRecorder->report(), $connectionName, $subjectContext, $this->projectRoot());

        if ($sweepNotice instanceof Finding) {
            $findings[] = $sweepNotice;
        }

        // The suppression chain (config · audit ignore · baseline · annotation · destructive opt-in) is
        // applied here, after the rule engine and before the reporter, so a second
        // run after a baseline shows only new findings — and never suppresses one
        // silently: the hidden findings and the stale instructions ride on the Result.
        // Which suppression sources could not be checked this run. An accepted finding from a tool
        // that never answered is not a finding somebody fixed, and reporting it as stale would send
        // a reader to delete a line that comes straight back on the next machine that has the tool.
        $unverifiable = UnverifiableToolPrefixes::from($diagnostics);

        // Which migrations this run read and which the project has, by name, asked once: the
        // baseline scope below and the outcome both need them.
        $readMigrations = array_map(static fn (PendingMigration $migration): string => $migration->migrationClass, $resolution->migrations);
        $existingMigrations = $this->existingMigrations($migrationPaths);

        $suppression = $this->suppressionResolver($applyBaseline)->resolve(
            // Deduplicated as the result is, so the candidates are numbered over the findings a
            // baseline written from a result holds. Two findings the result keeps as one would
            // number 0 and 1 here, and the second would stand over a baseline that holds the first.
            $this->candidates(Result::dedupe($findings), $run, $subjectContext),
            Suite::Lint,
            $unverifiable,
            $crossSuiteFindings,
            $this->baselineScope($activeRules, $toolGate, $readMigrations, $existingMigrations, $files !== []),
        );

        // …and each one is named, because "kept in the file" without a word is the same silence as
        // deleting it: nobody learns that this run checked less than the last one.
        //
        // Added to the VISIBLE findings rather than to `$findings`, which the resolver has already
        // read — appending there would have produced notices that never reach the report, which is
        // precisely the shape of defect this notice exists to prevent.
        $visible = $suppression->visible;

        foreach ($suppression->unverifiableBaselineEntries as $entry) {
            $visible[] = $this->unverifiableBaselineFinding($entry, $connectionName, $subjectContext);
        }

        $result = Result::of(
            $visible,
            $suppression->suppressed,
            $suppression->staleBaselineEntries,
            $suppression->unusedIgnoreRules);

        // What a baseline entry that matched nothing COSTS — the project's answer, read from the same
        // key the audit reads and applied through the same policy object, because one file cannot
        // mean two things depending on which command opened it. `report` (the default) names the
        // stale entries and leaves the verdict alone; `error` ends the run as a misconfiguration.
        $staleBreaks = StaleBaselinePolicy::fromConfig($this->config->get('sqlens.baseline.stale'))
            ->breaks($result->staleBaselineEntries);

        return new LintOutcome(
            $result,
            $context,
            $this->exitCodes->resolve($result, $context, $staleBreaks),
            $connectionName,
            pendingFiles: $pendingFiles,
            pendingStatements: $pendingStatements,
            pendingStatementsComplete: $pendingStatementsComplete,
            examined: true,
            staleBaselineBreaks: $staleBreaks,
            unreadMigrations: array_values(array_diff($existingMigrations, $readMigrations)),
            shadowNotes: $noteRecorder->notes(),
            pendingDoBlockPrivileges: $pendingDoBlockPrivileges,
            pendingCreatedUncaptured: $pendingCreatedUncaptured,
            pendingSyntax: $pendingSyntax,
        );
    }

    /**
     * The tables the `up()` of a migration the pre-scan kept from running creates and leaves empty,
     * read from its parse, sorted and each once: the names a `Schema::create()` gives,
     * lower-cased, and those of its raw `CREATE TABLE` texts, in their canonical form, each without
     * the ones a text of the same migration fills from another source.
     *
     * Only those: a migration on a connection of its own is undetermined too, and what it creates
     * lands in another database.
     *
     * @return list<string>
     */
    private function createdUncaptured(CaptureRun $run, ?DriverCanonicalization $syntax, SubjectContext $context): array
    {
        $created = [];

        foreach ($run->results as $result) {
            if ($result->section === CaptureSection::Up
                && $result->reason === UndeterminedReason::PreScanFlagged
                && $result->foundSubjects instanceof FoundSubjects) {
                $ofMigration = $result->foundSubjects->created;

                if ($syntax instanceof DriverCanonicalization) {
                    foreach ($result->foundSubjects->rawCreates as $sql) {
                        array_push($ofMigration, ...$this->createdByText($sql, $result, $syntax, $context));
                    }
                }

                array_push($created, ...$this->unfilledByTexts($ofMigration, $result->foundSubjects->rawWrites, $syntax));
            }
        }

        $created = array_values(array_unique($created));
        sort($created, SORT_STRING);

        return $created;
    }

    /**
     * The tables a raw text creates empty, read as a captured statement is read: split into its
     * statements, without the comments, through the canonicalization of the driver.
     *
     * The condition is the one the headroom check puts to a captured statement
     * ({@see EmptyCreates::createsEmpty()}).
     *
     * @return list<string>
     */
    private function createdByText(string $sql, CaptureResult $result, DriverCanonicalization $canonicalization, SubjectContext $context): array
    {
        // A text the splitter cannot read names no table this run can rely on.
        $statements = $this->statementsOf($sql, $canonicalization) ?? [];
        $canonicalizer = CanonicalizationPipeline::forDriver($canonicalization);
        $created = [];

        foreach ($statements as $index => $text) {
            $statement = $canonicalizer->canonicalizeRaw(new RawStatement(
                sql: $text,
                origin: new StatementOrigin($result->file, $result->migrationClass, $index, MigrationDirection::Up),
                withinTransaction: false,
            ), $context);

            if ($statement instanceof CanonicalStatement
                && $statement->statementKind === StatementKind::CreateTable
                && EmptyCreates::createsEmpty($statement->columnDefinitions, $statement->canonicalSql, $canonicalization)) {
                foreach ($statement->targets ?? [] as $target) {
                    $created[] = $target->qualifiedName();
                }
            }
        }

        return $created;
    }

    /**
     * The statements a raw text holds, each without its comments, or null where the splitter cannot
     * read the text.
     *
     * @return array<int, string>|null
     */
    private function statementsOf(string $sql, DriverCanonicalization $syntax): ?array
    {
        $parts = new StatementSplitter()->splitParts($sql, $syntax);

        return is_array($parts)
            ? array_map(static fn (StatementPart $part): string => CommentFreeStatement::of($part->text, $syntax), array_filter($parts, static fn (StatementPart $part): bool => $part->isSql()))
            : null;
    }

    /**
     * Those of these tables that no text of their migration fills from another source.
     *
     * A text can hold several statements, as `DB::unprepared()` runs them, so each is asked on its
     * own: the `CREATE TABLE` beside an `INSERT … VALUES` is no source of its rows. A text the
     * splitter cannot read, or one without a grammar to split it by, is asked as a whole.
     *
     * @param  list<string>  $tables
     * @param  list<string>  $writes
     * @return list<string>
     */
    private function unfilledByTexts(array $tables, array $writes, ?DriverCanonicalization $syntax): array
    {
        $statements = [];

        foreach ($writes as $sql) {
            $split = $syntax instanceof DriverCanonicalization ? $this->statementsOf($sql, $syntax) : null;

            array_push($statements, ...($split ?? [$sql]));
        }

        return array_values(array_filter($tables, static fn (string $table): bool => ! array_any(
            $statements,
            static fn (string $statement): bool => EmptyCreates::fills($statement, $table, $syntax),
        )));
    }

    /**
     * What the migration of each `up()` statement declares its `DO` blocks need, keyed by the
     * statement, or null when no migration of the run declares anything.
     *
     * Built here, where the statements are still grouped by the file they came from: the deploy
     * check reads them as one list, and a declaration answers only the blocks of its own migration.
     *
     * @return WeakMap<CapturedStatement, list<PrivilegeRequirement>>|null
     */
    private function declaredDoBlockPrivileges(CaptureRun $run): ?WeakMap
    {
        /** @var WeakMap<CapturedStatement, list<PrivilegeRequirement>> $declared */
        $declared = new WeakMap;

        foreach ($run->results as $captured) {
            if ($captured->section !== CaptureSection::Up || $captured->doBlockPrivileges === []) {
                continue;
            }

            foreach ($captured->statements as $statement) {
                $declared[$statement] = $captured->doBlockPrivileges;
            }
        }

        return count($declared) === 0 ? null : $declared;
    }

    /** The connection a run addresses: an explicit `--connection`, else the resolved default. */
    private function connectionName(?string $connection): string
    {
        if ($connection !== null && $connection !== '') {
            return $connection;
        }

        return $this->drivers->defaultConnectionName();
    }

    /**
     * The application's default migration paths: the framework's `database/migrations`
     * plus any a package registered on the migrator. Read from the migrator here (the
     * lint layer) rather than the console, which must name no database class.
     *
     * @return list<string>
     */
    private function defaultMigrationPaths(): array
    {
        // `databasePath()`, not `basePath('database/migrations')`. They are the same string in a
        // stock application and different the moment one relocates its database directory — and an
        // application that did would have SQLens linting a directory Laravel does not migrate from,
        // reporting clean while never having looked at the migrations that actually run.
        // Delegated to the shared resolver so the lint layer and the capture layer cannot end up
        // with different ideas of what a migration path is.
        return new MigrationPaths($this->app, $this->migrator, $this->config)->all();
    }

    /**
     * Open the source connection, and say whether it opened.
     *
     * Split out of {@see self::boundSourceSession()} so the connect can happen before the banner
     * read that depends on it  while the bounding still happens immediately after.
     *
     * A reserved engine is never opened. `sqlite` is refused a few lines further down as a non-goal
     * driver — and opening one creates the file, so connecting first to learn a version nobody will
     * use would leave a database behind on a run that refuses. The key is read from the
     * configuration, which answers without a connection, and the reserved set is the registry's,
     * asked through the manager.
     */
    private function openSource(string $connectionName): bool
    {
        if ($this->drivers->isReserved($this->driverKey($connectionName))) {
            return false;
        }

        try {
            $this->database->connection($connectionName)->getPdo();

            return true;
        } catch (Throwable) {
            // Left for the pending resolver to name: its own check turns this into a
            // `ConnectionUnreachable` skip, which says more than a crash here would.
            return false;
        }
    }

    /**
     * Bound the resolved source connection's own session — statement and lock
     * timeouts — before the first catalog query runs against it. This is the second
     * half of "first, do no harm" on the DEFAULT (pretend) path, which the shadow
     * side already honors on its own connection: a run against a production database
     * must never be able to wait forever behind a lock.
     *
     * It is called only after {@see self::openSource()} has confirmed a handle, so the
     * unreachable case never reaches here — that one is named by the resolver as a
     * ConnectionUnreachable skip. An engine with no known session-bounding statement is
     * left alone by the guard.
     */
    private function boundSourceSession(string $connectionName): Closure
    {
        $connection = $this->database->connection($connectionName);

        $budget = new CaptureConnectionResolver($this->drivers, $this->config)->sessionBudget();

        // Through the one seam, which owns the order (snapshot before apply) and the engine rule: on
        // PostgreSQL it writes nothing here, because a session `SET` on a borrowed connection lands,
        // behind a transaction pooler, on a backend this run will never see again. The reads that
        // need the bound there are the pending resolution's, and it bounds them in a transaction of
        // its own. See SessionGuard::within().
        return new SessionGuard($budget)->bind($connection);
    }

    /**
     * The configured `migration_paths`, or null when none are set. Read leniently —
     * the config validator owns malformed values, loudly — so a bad entry never
     * throws mid-run. An empty list means "not set": fall through to the application's
     * registered paths, exactly as a run with no --path does.
     *
     * @return list<string>|null
     */
    private function configuredMigrationPaths(): ?array
    {
        $configured = $this->config->get('sqlens.migration_paths');

        if (! is_array($configured)) {
            return null;
        }

        $paths = array_values(array_filter($configured, is_string(...)));

        return $paths === [] ? null : $paths;
    }

    /** @param  list<string>  $migrationPaths */
    private function resolvePending(string $connectionName, array $migrationPaths, bool $includeVendorMigrations): PendingResolution
    {
        $resolver = new PendingMigrationResolver(
            $this->database,
            $this->migrator,
            $migrationPaths,
            // From the configuration, through the one place that narrows it — see
            // {@see MigrationsTable}. The literal that stood here overrode a decision the
            // application had already made.
            MigrationsTable::from($this->config->get('database.migrations')),
            $this->projectRoot(),
            // The same budget `boundSourceSession()` above already applied, from the same resolver
            // rather than a second reading of the config. The inner bound is therefore identical to
            // the outer one on this path, which is why nesting them restores the outer value and
            // not the pre-run one.
            new SessionGuard(new CaptureConnectionResolver($this->drivers, $this->config)->sessionBudget()),
            $includeVendorMigrations,
        );

        return $resolver->resolve($connectionName);
    }

    /**
     * The single `--file` subject, or a named failure. The resolver opens no
     * connection — the fast path stays DB-free.
     *
     * @param  list<string>  $migrationPaths
     */
    private function resolveSingleFile(string $file, array $migrationPaths, string $connectionName): PendingMigration|SingleFileFailure
    {
        return new SingleFileResolver($this->migrator, $migrationPaths, $this->projectRoot())->resolve($file, $connectionName);
    }

    /** The `--file`-could-not-resolve outcome: no findings, the failure carried, misconfiguration exit. */
    private function fileMisconfiguration(SingleFileFailure $failure, string $file, RunContext $context, string $connectionName): LintOutcome
    {
        $result = Result::of([]);

        return new LintOutcome($result, $context, $this->exitCodes->resolve($result, $context, true), $connectionName, fileFailure: $failure, fileFailurePath: $file);
    }

    /**
     * The rule ids a baseline names that no rule of any driver carries.
     *
     * Reuses the audit half's check rather than repeating it — a second implementation would be a
     * second thing to keep in step, and the two would disagree exactly once, unnoticed.
     *
     * @return list<ConfigViolation>
     *
     * @throws UnreadableBaseline when the file cannot be read, which the run turns into its refusal
     */
    private function baselineViolations(): array
    {
        $baseline = new ConfiguredBaseline($this->config, $this->projectRoot())->forRun();

        return BaselineRuleIds::violations($baseline, $this->drivers->everyRule(), $this->drivers->everyToolPrefix());
    }

    /**
     * A rule id an `#[SqlensIgnore]` annotation names that no rule of any driver carries.
     *
     * ## Why this is a notice and its config-file twin is a refusal
     *
     * An ignore list is edited by whoever runs the tool today. An annotation sits in a migration
     * that shipped years ago and will never be touched again — so refusing a run over a rule that
     * has since been renamed would turn every project's history into a timer, and the older the
     * migration the likelier it names something gone. It is said, and the run continues.
     *
     * ## What the silence used to cost
     *
     * Nothing validated this form at all. The annotation carries a MANDATORY reason, so it reads
     * as a weighed decision for as long as nobody checks — while suppressing nothing, which is the
     * shape `ConfigIgnoreRule` warns about: an entry that matches nothing produces exactly what a
     * matching entry produces once the code is fixed.
     *
     * @param  list<RuleIdReference>  $references  what {@see annotationReferences()} collected
     * @return list<Finding>
     */
    private function annotationNotices(array $references, SubjectContext $subjectContext): array
    {
        if ($references === []) {
            return [];
        }

        $violations = $this->ruleIdValidator()->unknown($references);

        return array_map(
            fn (ConfigViolation $violation): Finding => Finding::undetermined(
                RunnerNotice::AnnotationUnknownRule->value,
                RunnerNotice::MESSAGE_PREFIX,
                $violation->message().' The finding it was written to hide is still reported, and the '
                    .'annotation carries a reason, so it reads as a decision somebody weighed while it '
                    .'suppresses nothing. The run continues: a migration that shipped years ago must not fail '
                    .'a run because a rule was renamed since.',
                UndeterminedReason::NotConfigured,
                // At the annotation itself, which names its migration class: two stale annotations are
                // two notices rather than one location the result keeps a single finding for.
                Location::inCallsite('annotation', 0, $violation->path, $this->projectRoot()),
                RunnerNotice::AnnotationUnknownRule->category(),
                RunnerNotice::AnnotationUnknownRule->level(),
                RunnerNotice::AnnotationUnknownRule->stability(),
                RunnerNotice::AnnotationUnknownRule->documentationUrl(),
                $subjectContext,
            ),
            $violations,
        );
    }

    /**
     * The rule ids the captured migrations' own annotations name.
     *
     * Split out from the notice so the same list feeds two questions — does the id exist, and is it
     * on its way out — without reading the attributes twice.
     *
     * @return list<RuleIdReference>
     */
    private function annotationReferences(CaptureRun $run): array
    {
        // Constructed here rather than injected: the class is stateless and readonly, and this is
        // the same way `SuppressionResolver` reaches for it.
        $annotations = new AnnotationSuppressionSource;
        $references = [];

        foreach ($run->results as $result) {
            foreach ($annotations->forClass($result->annotationClass) as $annotation) {
                foreach ($annotation->rules as $ruleId) {
                    // The migration CLASS, not the file: that is what the reference form takes, and
                    // it is what a reader greps for once the notice sends them looking.
                    $references[] = RuleIdReference::inAnnotation($ruleId, (string) $result->annotationClass);
                }
            }
        }

        return $references;
    }

    /**
     * A suppression that names a rule on its way out, with the id that replaced it.
     *
     * ## What this says that nothing else does
     *
     * The audit suite reports a deprecated RULE — every one of them, whether or not a project
     * mentions it. What it cannot say is which line of your configuration named it, and that is the
     * line somebody has to edit. This one points at the entry.
     *
     * It also reaches a suite the other notice does not: nothing in a lint run says anything about
     * deprecation today, and lint is the suite that fires on every migration.
     *
     * ## Never an error
     *
     * Governance says rules are deprecated and never deleted, so the entry still means something —
     * it points at a check that will stop checking. Refusing over it would make a correct
     * configuration fail for having been written earlier.
     *
     * The baseline form is not covered here. Its references are built inside
     * {@see BaselineRuleIds}, behind a different seam, so a baseline naming a deprecated rule draws
     * no notice from this method.
     *
     * @param  list<RuleIdReference>  $annotationReferences
     * @return list<Finding>
     */
    private function deprecatedSuppressionNotices(array $annotationReferences, SubjectContext $subjectContext): array
    {
        $references = [
            ...ConfigIgnoreReferences::of($this->config->get('sqlens.ignore')),
            ...$annotationReferences,
        ];

        if ($references === []) {
            return [];
        }

        $validator = $this->ruleIdValidator();
        $findings = [];

        // One reference at a time, so each notice is located at the suppression it is about.
        foreach ($references as $reference) {
            foreach ($validator->deprecationNotices([$reference]) as $notice) {
                $findings[] = Finding::undetermined(
                    RunnerNotice::SuppressionDeprecatedRule->value,
                    RunnerNotice::MESSAGE_PREFIX,
                    $notice,
                    UndeterminedReason::NotConfigured,
                    Location::inCallsite('suppression', 0, $reference->describe(), $this->projectRoot()),
                    RunnerNotice::SuppressionDeprecatedRule->category(),
                    RunnerNotice::SuppressionDeprecatedRule->level(),
                    RunnerNotice::SuppressionDeprecatedRule->stability(),
                    RunnerNotice::SuppressionDeprecatedRule->documentationUrl(),
                    $subjectContext,
                );
            }
        }

        return $findings;
    }

    /**
     * The validator every suppression check in this runner asks.
     *
     * Built once here rather than at each call site, so the three questions — does the id exist, is
     * it deprecated, is it a tool rule this build does not describe — are answered against the same
     * population. Three constructions would agree until somebody widened one of them.
     *
     * The tool namespaces are DERIVED from the drivers' own adapters, never listed: a written list
     * is right on the day it is written and blind on the day a driver package brings a third tool,
     * and it fails in the direction that reads as a typo.
     */
    private function ruleIdValidator(): RuleIdValidator
    {
        return new RuleIdValidator(
            RuleRegistry::fromRules($this->drivers->everyRule()),
            EmittableIds::shipped()->all(),
            $this->drivers->everyToolPrefix(),
        );
    }

    /**
     * A suppression naming a tool rule this build does not describe — accepted, and said.
     *
     * The capability a consumer asked for: `sqlens.ignore` may name `SQUAWK.<rule>` or
     * `PGLS.<rule>` even when the shipped map has no row for it, so a project can silence one
     * known finding without waiting for a release here — and without the only lever it had before,
     * which frees the entire `tool_rule_unmapped` bucket, including the locking rules the tool is
     * installed for.
     *
     * Reported rather than accepted silently, because a tool namespace is where a typo is likeliest
     * and nothing here can spell-check somebody else's ids.
     *
     * @param  list<RuleIdReference>  $annotationReferences
     * @return list<Finding>
     */
    private function undescribedToolRuleNotices(array $annotationReferences, SubjectContext $subjectContext): array
    {
        $references = [
            ...ConfigIgnoreReferences::of($this->config->get('sqlens.ignore')),
            ...$annotationReferences,
        ];

        if ($references === []) {
            return [];
        }

        $validator = $this->ruleIdValidator();
        $findings = [];

        // One reference at a time, so each notice is located at the suppression it is about.
        foreach ($references as $reference) {
            foreach ($validator->undescribedToolRules([$reference]) as $notice) {
                $findings[] = Finding::undetermined(
                    RunnerNotice::SuppressionToolRuleUndescribed->value,
                    RunnerNotice::MESSAGE_PREFIX,
                    $notice,
                    UndeterminedReason::NotConfigured,
                    Location::inCallsite('suppression', 0, $reference->describe(), $this->projectRoot()),
                    RunnerNotice::SuppressionToolRuleUndescribed->category(),
                    RunnerNotice::SuppressionToolRuleUndescribed->level(),
                    RunnerNotice::SuppressionToolRuleUndescribed->stability(),
                    RunnerNotice::SuppressionToolRuleUndescribed->documentationUrl(),
                    $subjectContext,
                );
            }
        }

        return $findings;
    }

    /**
     * The rule ids `sqlens.ignore` names that no rule of any driver carries.
     *
     * ## Why this had to be added rather than merely moved
     *
     * `RuleIdValidator` opens by saying it checks "the ignore list, the baseline, and the
     * `#[SqlensIgnore]` annotations". Measured, this form was reached by `sqlens:agent-rules` and
     * by nothing else — a command a project may never run. So in the suite that fires on every
     * migration, a typo here suppressed nothing and said nothing, which is the failure that same
     * docblock calls the single most expensive misconfiguration there is.
     *
     * ## Read through the shared reader, never a second copy
     *
     * {@see ConfigIgnoreReferences} is the one place that turns the configured list into
     * references, so this run and the catalog build cannot form different opinions about the same
     * file. What to do about a violation stays here; what the file says does not.
     *
     * ## Checked against every driver's rules, and against the shipped emittable ids
     *
     * Every driver, for the reason the audit half gives: an id that names a real MySQL rule is a
     * different mistake from an id that names nothing, and validating against one engine would
     * collapse the two. The emittable set is the wider net beside it — a project may legitimately
     * ignore a `CAP.L0.*` or a `SQUAWK.*` id, and neither is a `Rule` object.
     *
     * @return list<ConfigViolation>
     */
    private function ignoreViolations(): array
    {
        return $this->ruleIdValidator()
            ->unknown(ConfigIgnoreReferences::of($this->config->get('sqlens.ignore')));
    }

    /**
     * The refusal for a configuration that names rules which do not exist: no findings about
     * migrations, one notice per violation, and the misconfiguration exit.
     *
     * Each notice is located at the file its entry is in and at the entry itself, and says, in that
     * file's terms, why the run stopped. Located at the file alone, two broken entries shared one
     * location, and the result, which keeps one finding per rule and location, reported only the
     * first: a project with three typos fixed one per run.
     *
     * @param  array{baseline: list<ConfigViolation>, 'sqlens.ignore': list<ConfigViolation>}  $violations
     */
    private function refusedConfig(array $violations, RunContext $context, string $connectionName, string $configuredDriver, bool $strict, ResolvedServerVersion $resolvedVersion): LintOutcome
    {
        // Built from the CONFIGURED driver name rather than from a resolved driver: this refusal
        // happens before the engine is resolved, on purpose, and a finding about the project's own
        // files does not need the engine to be supported to be true. The name is what
        // `database.connections.<name>.driver` says, which is all a reader needs to know which run
        // this was.
        $subjectContext = new SubjectContext($configuredDriver, $context->profile->value, $strict, $resolvedVersion, $connectionName);
        $findings = [];

        foreach ($violations as $file => $fileViolations) {
            foreach ($fileViolations as $violation) {
                // UNDETERMINED, not a fail, and that is the same choice the audit half makes. The run
                // did not find a problem in a migration — it could not run at all, which is what the
                // third value is for. It also decides whether a reader ever sees this: a fail is level
                // gated, so a refusal reported as one vanishes from a run at a lower level, and the
                // command would exit non-zero while the report said nothing about why. Measured.
                $findings[] = Finding::undetermined(
                    RunnerNotice::InvalidConfigReference->value,
                    RunnerNotice::MESSAGE_PREFIX,
                    $violation->message().' '.$this->configRefusalReason($file),
                    UndeterminedReason::NotConfigured,
                    Location::inCallsite($file, 0, $violation->path, $this->projectRoot()),
                    RunnerNotice::InvalidConfigReference->category(),
                    RunnerNotice::InvalidConfigReference->level(),
                    RunnerNotice::InvalidConfigReference->stability(),
                    RunnerNotice::InvalidConfigReference->documentationUrl(),
                    $subjectContext,
                );
            }
        }

        return new LintOutcome(Result::of($findings), $context, ExitCode::Misconfiguration, $connectionName);
    }

    /** Why an entry that can match nothing stops the run, in the terms of the file it is written in. */
    private function configRefusalReason(string $file): string
    {
        if ($file === 'baseline') {
            return 'Nothing was linted: a baseline entry that no run can match suppresses nothing while looking set, '
                .'and — unlike an ignore list — it cannot be noticed from the output, because an entry that '
                .'matches nothing produces exactly what a matching entry produces once the code is fixed.';
        }

        return 'Nothing was linted: an ignore entry that names no rule silences nothing while looking set, and a '
            .'rule believed to be off but still reporting is read past for months.';
    }

    /** The unsupported-engine outcome: no findings, the failure carried, misconfiguration exit. */
    private function unsupported(DriverResolutionFailure $failure, RunContext $context, string $connectionName): LintOutcome
    {
        $result = Result::of([]);

        return new LintOutcome($result, $context, $this->exitCodes->resolve($result, $context, true), $connectionName, $failure);
    }

    /** The unreadable-baseline outcome: no findings, the reason carried, misconfiguration exit. */
    private function unreadableBaseline(UnreadableBaseline $failure, RunContext $context, string $connectionName): LintOutcome
    {
        $result = Result::of([]);

        return new LintOutcome($result, $context, $this->exitCodes->resolve($result, $context, true), $connectionName, unreadableBaseline: $failure->getMessage());
    }

    /**
     * The unresolvable-pending outcome: one named LINT.SKIPPED undetermined finding,
     * never an empty pass.
     *
     * @param  list<string>  $migrationPaths
     */
    private function skipped(PendingResolution $resolution, string $connectionName, array $migrationPaths, SubjectContext $subjectContext, RunContext $context): LintOutcome
    {
        // A skipped resolution always carries a reason (the type enforces it); the
        // throw guards that invariant rather than inventing a default.
        $reason = $resolution->skip ?? throw new LogicException('An unresolved pending resolution without a skip reason is unconstructible.');

        $result = Result::of([$this->skipFinding($reason, $resolution->skipText() ?? $reason->description(), $connectionName, $migrationPaths, $subjectContext)]);

        return new LintOutcome($result, $context, $this->exitCodes->resolve($result, $context, false), $connectionName);
    }

    /**
     * @param  string  $message  the skip's description, followed by its remedy where the resolver named one
     * @param  list<string>  $migrationPaths
     */
    private function skipFinding(PendingSkipReason $reason, string $message, string $connectionName, array $migrationPaths, SubjectContext $subjectContext): Finding
    {
        // The skip is about the migration source for a connection, not a single
        // migration, so it is located at the first configured path as a callsite.
        $path = $migrationPaths[0] ?? 'database/migrations';

        return Finding::undetermined(
            $reason->ruleId(),
            RunnerNotice::MESSAGE_PREFIX,
            $message,
            $reason->undeterminedReason(),
            Location::inCallsite($path, 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::Skipped->category(),
            RunnerNotice::Skipped->level(),
            RunnerNotice::Skipped->stability(),
            // The id here is dynamic (`LINT.SKIPPED.<reason>`), but every skip reason shares one
            // page, so the URL comes from the family rather than from the specific id.
            RunnerNotice::Skipped->documentationUrl(),
            $subjectContext,
        );
    }

    /** The capture-layer producers the run reports through — the shipped set, never a second list. */
    private function collector(): CaptureFindingCollector
    {
        return new CaptureFindingCollector(
            CaptureFindingCatalog::rules(),
            CaptureFindingCatalog::detectors(),
        );
    }

    /**
     * The reproducibility header, populated with this run's parameters: the config
     * collector supplies the severity floor, strict flags, profile and package
     * version; this run overrides the mode (the flag, not config), the addressed
     * server version, the active level (flag over config), the level gate's
     * active/hidden rule counts, the categories the run was scoped to, the discovered
     * tool versions, and the resolved strict-tool flag.
     *
     * @param  list<string>  $activeCategories
     * @param  array<string, string>  $toolVersions
     */
    private function buildContext(string $connectionName, Today $today, CaptureMode $mode, ResolvedServerVersion $resolvedVersion, int $level, int $activeRules, int $hiddenRules, array $activeCategories, array $toolVersions, bool $strictTools, bool $roundtrip, ?DriverResolutionFailure $floorFailure = null, ?GuardDecision $guard = null, ?Driver $driver = null): RunContext
    {
        $base = $this->contextCollector->collect(ReportingCaptureMode::from($mode->value));

        return new RunContext(
            // The marker rides IN the version string rather than in a new header key. One
            // change then reaches all three reporters, the header's key set stays closed (a
            // contract test pins it), and the JSON schema version does not move. The field has
            // carried prose since the first build — "unknown (no server version could be
            // determined)" — so nothing can be parsing it as a bare semver.
            //
            // It states a PREMISE of the run, not a finding, which is why suppressing the
            // notice does not remove it: baselining a finding hides the finding, it does not
            // make the server newer.
            serverVersions: [new ReportedServerVersion($connectionName, $this->headerVersion($resolvedVersion, $floorFailure, $driver), $resolvedVersion->source)],
            toolVersions: $toolVersions,
            mode: ReportingCaptureMode::from($mode->value),
            profile: $base->profile,
            strictTools: $strictTools,
            strictUndetermined: $base->strictUndetermined,
            roundtrip: $roundtrip,
            sqlensVersion: $base->sqlensVersion,
            level: $level,
            minSeverity: $base->minSeverity,
            activeRuleCount: $activeRules,
            hiddenRuleCount: $hiddenRules,
            activeCategories: $activeCategories,
            admittedStability: $base->admittedStability,
            // Null for every run that asked no guard — a pretend lint creates nothing. Passed
            // through rather than re-derived: the decision the captor obeyed is the one the header
            // reports, so the two can never describe different runs.
            guard: $guard,
            // From the base rather than read again: the collector owns that read, and this runner
            // already has its answer in hand.
            guardProfile: $base->guardProfile,
            // The same reading the rules got, not a second one. This method is handed the value the
            // run created at its door, so the day in the header is the day that was judged on rather
            // than a re-read that agrees on every run but the one that matters.
            today: $today,
        );
    }

    /** The strict-tool flag: the CLI flag when given (it overrides), else the config's. */
    private function resolveStrictTools(?bool $strictTools): bool
    {
        return $strictTools ?? ($this->config->get('sqlens.strict_tools') === true);
    }

    /**
     * The versions of the tools that were found — name => version — for the header. A
     * missing tool contributes nothing here (it is reported as a finding instead), so
     * the header lists exactly what actually ran.
     *
     * @param  list<ToolDiagnostic>  $diagnostics
     * @return array<string, string>
     */
    private function toolVersions(array $diagnostics): array
    {
        // The derivation moved to ToolDiagnostic, so the audit route can reach it too. This stays as
        // the named call site because the argument list at buildContext() reads better for it.
        return ToolDiagnostic::versionsOf($diagnostics);
    }

    /**
     * Whether any tool is a fixable not-found — the only absence a strict run fails on.
     *
     * @param  list<ToolDiagnostic>  $diagnostics
     */
    private function hasStrictFailure(array $diagnostics): bool
    {
        return array_any($diagnostics, fn (ToolDiagnostic $diagnostic): bool => $diagnostic->failsStrict());
    }

    /**
     * The strict-tool stop: no capture, the misconfiguration exit, and one named
     * finding per missing tool so the reason is never anonymous.
     *
     * @param  list<ToolDiagnostic>  $diagnostics
     */
    private function strictToolStop(array $diagnostics, string $connectionName, SubjectContext $subjectContext, RunContext $context): LintOutcome
    {
        $findings = [];

        foreach ($diagnostics as $diagnostic) {
            if ($diagnostic->isMissing()) {
                $findings[] = $this->missingToolFinding($diagnostic, $connectionName, $subjectContext);
            }
        }

        $result = Result::of($findings);

        return new LintOutcome($result, $context, $this->exitCodes->resolve($result, $context, true), $connectionName);
    }

    /**
     * A missing tool as an undetermined finding: it names the tool, what it would have
     * added, and — for a platform with no build — that the absence is a platform
     * reality rather than a fixable install.
     *
     * Delegated to {@see MissingToolNotice}, which the audit route needs verbatim.
     *
     * Kept as a method rather than inlined at both call sites: this runner calls it from two
     * places, and threading the project root through each of them would put the same three
     * arguments in two spots that must never disagree.
     */
    private function missingToolFinding(ToolDiagnostic $diagnostic, string $connectionName, SubjectContext $subjectContext): Finding
    {
        return MissingToolNotice::for(RunnerNotice::SkippedMissingTool, $diagnostic, $connectionName, $this->projectRoot(), $subjectContext);
    }

    /**
     * What the committed debt account and this run say about each other, as findings.
     *
     * Returns nothing at all when the caller asked for no debt pass or the project switched the
     * account off — a project that has not adopted it should not be told about a file it never
     * created.
     *
     * @param  list<Finding>  $findings  the run's findings so far; debts are derived from them
     * @param  list<Rule>  $rules  the rules that ran, so a finding can be traced to the one claiming it
     * @return list<Finding>
     */
    private function debtFindings(?DebtMode $debt, array $findings, array $rules, string $driverKey, SubjectContext $subjectContext, bool $singleFile, Today $today): array
    {
        if (! $debt instanceof DebtMode || $this->config->get('sqlens.deploy.debt.enabled') !== true) {
            return [];
        }

        // A recording run asked for from the single-file view. Named and undetermined rather than
        // refused: `--file` is the pre-commit path, and failing the hook over a flag combination
        // would block a commit instead of doing the lint the hook exists for. The mode falls back
        // to reading, and the fall-back is the finding rather than a silence.
        $notRecordable = $debt === DebtMode::Record && $singleFile;

        if ($notRecordable) {
            $debt = DebtMode::Check;
        }

        // Passed on without narrowing, deliberately. The registry answers `DriverCanonicalization`
        // or a named failure, and a guard here would be an unreachable branch in the middle of the
        // run: the same registry decides whether the driver is known at all, so a driver with no
        // canonicalization is refused at RESOLUTION — exit 2, with a message about the engine —
        // and never reaches a line of this method. Measured, not assumed. The registrar takes the
        // union and answers nothing for a failure, which is the one place that decision belongs.
        $canonicalization = $this->extensions->forDriver($driverKey);

        $configured = $this->config->get('sqlens.deploy.debt.path');
        $path = is_string($configured) && $configured !== '' ? $configured : DebtLedger::DEFAULT_PATH;
        $absolute = $this->projectRoot().'/'.$path;

        $ledger = DebtLedger::load(new Filesystem, $absolute);

        // A ledger this build cannot act on is the one place "no debts" would be a lie in the most
        // comfortable direction: a clean report at exactly the moment nobody can say whether the
        // project is clean.
        if (! $ledger->isUsable()) {
            return [$this->debtNotice(
                RunnerNotice::DebtLedgerUnreadable,
                $ledger->refusal instanceof DebtLedgerRefusal ? $ledger->refusal->detail : 'the debt ledger could not be read',
                $ledger->refusal instanceof DebtLedgerRefusal ? $ledger->refusal->reason : UndeterminedReason::DebtLedgerUnreadable,
                $path,
                $subjectContext,
            )];
        }

        $reconciliation = DebtReconciliation::of(
            $ledger,
            DebtRegistrar::candidates($findings, $rules, $canonicalization, $today->value),
            // This run reads MIGRATIONS. A debt the catalog knows about and no migration explains
            // is invisible here — not absent, invisible — so it is outside what this run may judge.
            // Before the scope existed, recording from lint would have deleted every such entry on
            // its next pass, for the honest reason that it could not see them.
            DebtRegistrar::scopeOf($rules, DebtOrigin::Migration),
        );

        $notices = [];

        if ($notRecordable) {
            $notices[] = $this->debtNotice(
                RunnerNotice::DebtNotRecordable,
                'a recording run was asked for with --file, and one migration cannot tell an open debt '
                .'from a settled one — the migration that settles it is a different file. Recording from '
                .'this view would remove entries for the honest reason that this run could not see them, '
                .'so nothing was written. Run it over the full pending set to record.',
                UndeterminedReason::StructurallyNotApplicable,
                'fast-path',
                $subjectContext,
            );
        }

        foreach ($reconciliation->unrecorded as $entry) {
            $notices[] = $this->debtNotice(
                RunnerNotice::DebtUnrecorded,
                sprintf(
                    '%s on `%s` is an open end this run owes, and the debt ledger has no entry for it. '
                    .'Finish it, or run `sqlens:lint --debt=record` to start counting how long it has '
                    .'been outstanding.',
                    $entry->kind,
                    $entry->object,
                ),
                null,
                $entry->object,
                $subjectContext,
                $entry,
            );
        }

        foreach ($reconciliation->stale as $entry) {
            $notices[] = $this->debtNotice(
                RunnerNotice::DebtStaleEntry,
                sprintf(
                    'The ledger records %s on `%s` and this run does not owe it — most likely somebody '
                    .'finished it. `sqlens:lint --debt=record` removes the entry. If this run could not '
                    .'have seen it (a narrowed level or category), leave it.',
                    $entry->kind,
                    $entry->object,
                ),
                null,
                $entry->object,
                $subjectContext,
                $entry,
            );
        }

        foreach ($reconciliation->acknowledgedGone as $entry) {
            $notices[] = $this->debtNotice(
                RunnerNotice::DebtAcknowledgedGone,
                sprintf(
                    '%s on `%s` is recorded as knowingly carried ("%s") and this run did not detect it. '
                    .'It is KEPT rather than removed: the written reason is what would be lost, and a '
                    .'debt that reappears later would come back with its age restarted. Remove the entry '
                    .'by hand once you are sure it is settled.',
                    $entry->kind,
                    $entry->object,
                    $entry->reason === '' ? 'no reason recorded' : $entry->reason,
                ),
                null,
                $entry->object,
                $subjectContext,
                $entry,
            );
        }

        // An acknowledgment whose review date has passed. Read over the RECORDED set rather than
        // over any one list above, because it applies to an entry whether or not this run still
        // detects the debt — the decision expires on its own schedule.

        foreach ($reconciliation->recorded as $entry) {
            if ($entry->state !== DebtState::Acknowledged) {
                continue;
            }
            if ($entry->reviewAt === null) {
                continue;
            }
            if ($entry->reviewAt >= $today->value) {
                continue;
            }
            $notices[] = $this->debtNotice(
                RunnerNotice::DebtAcknowledgmentExpired,
                sprintf(
                    'The decision to carry %s on `%s` ("%s") was due for review on %s. The debt is '
                    .'not worse than it was — the DECISION has expired. Renew it with a new '
                    .'`review_at`, or settle the debt and let the entry go.',
                    $entry->kind,
                    $entry->object,
                    $entry->reason,
                    $entry->reviewAt,
                ),
                null,
                $entry->object,
                $subjectContext,
                $entry,
            );
        }

        // The write. It happens after the findings are built, so a recording run reports exactly what
        // it wrote, and a write that did not happen throws rather than leaving that report untrue.
        if ($debt === DebtMode::Record && ! $reconciliation->isSettled()) {
            DebtLedger::of($reconciliation->recorded)->write(new Filesystem, $absolute);
        }

        return $notices;
    }

    /**
     * One debt notice, located on the object it is about rather than on a file nobody can open.
     *
     * One repository-side debt notice.
     *
     * The ENTRY is what makes the finding machine-readable, and it arrives here rather than at each
     * call site for the reason {@see Finding::withStatistics()} exists: one attachment point cannot
     * be forgotten, six can. It is nullable because two of these notices are statements about the
     * ACCOUNT — an unreadable ledger, a fast-path run that must not record — and there is no debt
     * for them to describe. Giving those a `debt_kind` would invent one out of the fact that none
     * could be read.
     *
     * The age is deliberately not computed here. This side reconciles what a run owes against the
     * file and holds no reference date; {@see DebtContext::unaged()} says so by name rather than by
     * passing a zero that would read as "recorded today".
     */
    private function debtNotice(RunnerNotice $notice, string $message, ?UndeterminedReason $reason, string $object, SubjectContext $subjectContext, ?DebtEntry $entry = null): Finding
    {
        $location = Location::inCallsite('debt:'.$object, 0, $notice->value, $this->projectRoot());

        $finding = $reason instanceof UndeterminedReason
            ? Finding::undetermined($notice->value, RunnerNotice::MESSAGE_PREFIX, $message, $reason, $location, $notice->category(), $notice->level(), $notice->stability(), $notice->documentationUrl(), $subjectContext)
            : Finding::fail($notice->value, RunnerNotice::MESSAGE_PREFIX, $message, $location, $notice->category(), $notice->level(), $notice->stability(), $notice->documentationUrl(), $subjectContext);

        return $entry instanceof DebtEntry ? $finding->withDebt(DebtContext::unaged($entry)) : $finding;
    }

    /**
     * A baseline entry whose source did not answer this run.
     *
     * Undetermined, never a failure and never silence. The entry describes a finding somebody
     * accepted from a tool that was not asked — so it is neither fixed nor broken, and the only
     * honest thing to say is that nobody looked.
     */
    private function unverifiableBaselineFinding(BaselineEntry $entry, string $connectionName, SubjectContext $subjectContext): Finding
    {
        return Finding::undetermined(
            RunnerNotice::SkippedMissingTool->value,
            RunnerNotice::MESSAGE_PREFIX,
            sprintf(
                'The baseline accepts %s, and the tool that reports it did not run — so this entry was not checked rather than fixed. It stays in the file.',
                $entry->ruleId,
            ),
            UndeterminedReason::MissingExternalTool,
            Location::inCallsite('baseline:'.$entry->ruleId, 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::SkippedMissingTool->category(),
            RunnerNotice::SkippedMissingTool->level(),
            RunnerNotice::SkippedMissingTool->stability(),
            RunnerNotice::SkippedMissingTool->documentationUrl(),
            $subjectContext,
        );
    }

    /** The active strictness level: the flag when given (the command validated it), else the config's. */
    private function resolveLevel(?int $level): int
    {
        if ($level !== null) {
            return $level;
        }

        $configured = $this->config->get('sqlens.level');

        return is_int($configured) ? max(0, min(9, $configured)) : 0;
    }

    /**
     * The categories a run is scoped to: the flag values when given (the command validated them),
     * else the config's `sqlens.categories`. An empty result means no filter — every category —
     * exactly as an empty config list does.
     *
     * Resolved by {@see CategorySelection::forRun()} rather than here, because the audit suite has
     * to answer this identically and a second reading of one key is how the two suites started
     * disagreeing about what `--category` defaults to.
     *
     * @param  list<string>|null  $categories
     * @return list<Category>
     */
    private function resolveCategories(?array $categories): array
    {
        return CategorySelection::forRun($categories, $this->config->get('sqlens.categories'))->categories;
    }

    /**
     * The suppression chain for this run, built from the lint context: the resolved
     * baseline file, the `ignore` config block, the reasons a project has explicitly
     * accepted living without, and whether it has opted in project-wide to destructive
     * operations. The order is `config · audit ignore · baseline · annotation · destructive opt-in`
     * — config first and the baseline third, which is the resolver's own `ORDER`, and it decides
     * which layer a report blames and how a baseline burn-down counts. Standing before temporary is
     * the mnemonic. The order and the mechanism are owned by the suppression layer; this only wires
     * them.
     */
    private function suppressionResolver(bool $applyBaseline): SuppressionResolver
    {
        return SuppressionResolver::for(
            $applyBaseline ? $this->baselineFile() : BaselineFile::of([]),
            $this->config->get('sqlens.ignore'),
            $this->allowedUndetermined(),
            $this->allowsDestructiveProjectWide(),
        );
    }

    /**
     * Whether the project has opted in project-wide to destructive operations, from
     * `sqlens.allow_destructive`. Read leniently — the config validator owns a malformed
     * value, loudly — so a non-boolean never throws mid-run; only a literal `true`
     * grants it. It never hides a destructive finding: the reporting layer turns it into
     * a named, visible suppression.
     */
    private function allowsDestructiveProjectWide(): bool
    {
        return $this->config->get('sqlens.allow_destructive') === true;
    }

    /**
     * Which baseline entries this run can judge.
     *
     * The baseline also holds the audit suite's catalog entries, which no lint run reads, and the
     * entries of rules this run's gates left out: `sqlens:security` and a run under `--category`
     * or `--level` apply a part of the suite, and an entry of the rest matched nothing because
     * nobody asked for it. Squawk's findings pass the level and the categories the same way.
     *
     * And a run reads only some of the migrations: the pending ones, which leaves out every
     * migration that already ran on this database, or the files given to `--file`. An entry about
     * a migration the project still has and the run did not read is left alone. The project's
     * migrations are read from the run's paths and the ones the application registers, so a run
     * over `--path` leaves the others alone as well.
     *
     * @param  list<Rule>  $activeRules  the rules the run applied, after every gate
     * @param  list<string>  $read  the migrations the run read, by name
     * @param  list<string>  $existing  every migration the project has, by name
     */
    private function baselineScope(array $activeRules, ToolFindingGate $toolGate, array $read, array $existing, bool $fastPath): BaselineScope
    {
        return BaselineScope::of(Suite::Lint, $this->drivers->everyRule(), [LocationKind::Migration, LocationKind::Callsite], $activeRules)
            ->without($this->squawk->unaskedIds($toolGate, $fastPath))
            ->readingOnly($read, $existing);
    }

    /**
     * Every migration the project has, by name: those in the run's paths and in the ones the
     * application registers.
     *
     * @param  list<string>  $migrationPaths
     * @return list<string>
     */
    private function existingMigrations(array $migrationPaths): array
    {
        return array_map(
            strval(...),
            array_keys($this->migrator->getMigrationFiles(array_values(array_unique([...$migrationPaths, ...$this->defaultMigrationPaths()])))),
        );
    }

    /**
     * One suppression candidate per finding: its fingerprint (rule id, location and the
     * canonical statement it carries), its ordinal among identical fingerprints, and the
     * migration it came from as the annotation carrier — so a class-level `#[SqlensIgnore]`
     * can reach it even when the migration produced no statements.
     *
     * @param  list<Finding>  $findings
     * @return list<SuppressionCandidate>
     */
    private function candidates(array $findings, CaptureRun $run, SubjectContext $context): array
    {
        $carriers = [];
        foreach ($run->results as $result) {
            $carriers[$result->migrationClass] = $result->annotationCarrier($context);
        }

        $ordinals = [];
        $candidates = [];

        foreach ($findings as $finding) {
            $fingerprint = FindingFingerprint::ofFinding($finding);
            $ordinal = $ordinals[$fingerprint->value] ?? 0;
            $ordinals[$fingerprint->value] = $ordinal + 1;

            $migrationClass = $finding->location->migrationClass;
            $subject = is_string($migrationClass) ? ($carriers[$migrationClass] ?? null) : null;

            $candidates[] = new SuppressionCandidate($finding, $fingerprint, $ordinal, $subject);
        }

        return $candidates;
    }

    /**
     * The baseline the run suppresses against: the file at `sqlens.baseline.path`, or an empty
     * baseline when none is configured or present. A file that cannot be read never gets this far:
     * the run refused it before the engine was resolved, with the reason named.
     */
    private function baselineFile(): BaselineFile
    {
        return new ConfiguredBaseline($this->config, $this->projectRoot())->forRun();
    }

    /**
     * The undetermined finding for a run that judged no migration at all.
     *
     * It names the paths, because the first question a reader has is "which directory did it look
     * in", and the answer decides between the two very different causes: a path that holds nothing,
     * and a path whose migrations have all already run.
     *
     * @param  list<string>|null  $migrationPaths
     */
    private function noMigrationsReadFinding(string $connectionName, ?array $migrationPaths, SubjectContext $subjectContext): Finding
    {
        $paths = $migrationPaths === null || $migrationPaths === [] ? 'the application default paths' : implode(', ', $migrationPaths);

        return Finding::undetermined(
            RunnerNotice::NoMigrationsRead->value,
            RunnerNotice::MESSAGE_PREFIX,
            sprintf('No migration was read, so the run judged nothing (%s). --path lints the PENDING migrations of a connection, and nothing is pending once they have all run; lint before the migration step, or name the files with --file.', $paths),
            UndeterminedReason::NoMigrationsRead,
            Location::inCallsite('--path', 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::NoMigrationsRead->category(),
            RunnerNotice::NoMigrationsRead->level(),
            RunnerNotice::NoMigrationsRead->stability(),
            RunnerNotice::NoMigrationsRead->documentationUrl(),
            $subjectContext,
        );
    }

    /**
     * The undetermined reasons a project has explicitly accepted living without, through the one
     * reader both suites share.
     *
     * @return list<UndeterminedReason>
     */
    private function allowedUndetermined(): array
    {
        return SuppressionResolver::allowedUndetermined($this->config->get('sqlens.suppression.allow_undetermined'));
    }

    /**
     * The undetermined finding for a category filter that admitted no rules: it names
     * the scope so the emptiness is a visible, actionable result rather than a pass.
     *
     * @param  list<string>  $activeCategories
     */
    private function noActiveRulesFinding(array $activeCategories, string $connectionName, SubjectContext $subjectContext): Finding
    {
        return Finding::undetermined(
            RunnerNotice::NoActiveRules->value,
            RunnerNotice::MESSAGE_PREFIX,
            sprintf('No rules are active for the requested categories (%s); the run checked nothing. Widen the --category scope or the level.', implode(', ', $activeCategories)),
            UndeterminedReason::NoActiveRules,
            Location::inCallsite('--category', 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::NoActiveRules->category(),
            RunnerNotice::NoActiveRules->level(),
            RunnerNotice::NoActiveRules->stability(),
            RunnerNotice::NoActiveRules->documentationUrl(),
            $subjectContext,
        );
    }

    /**
     * Resolve the server version this run reasons about — the flag, the config pin,
     * the real detected version, or a named undetermined — in that precedence. The
     * raw banner is read from the already-open handle without connecting; parsing and
     * precedence live in the driver-neutral resolver.
     */
    private function resolveVersion(string $connectionName, ?string $assumeServerVersion, ?string $banner): ResolvedServerVersion
    {
        return $this->versionResolver->resolve($this->driverKey($connectionName), $assumeServerVersion, $banner);
    }

    /**
     * The server's RAW version banner, through the one acquisition unit, or null.
     *
     * It opens nothing — the unit reads the PDO the connection is already holding — so on a
     * cold CLI process this is null, and that is the ordinary correct answer rather than a
     * fault: a `--file` run has no database at all, and a fresh `artisan` process has not
     * touched one yet. A throwing connection collapses to null for the same reason the inline
     * try/catch did: an unreachable connection is named by the pending resolver, not here.
     *
     * Separated from {@see self::resolveVersion()} because the raw banner is needed a second
     * time, for a different question: the floor is judged on the string the SERVER sent, never
     * on the normalized form, and the two answers must come from one acquisition.
     */
    private function detectedBanner(string $connectionName): ?string
    {
        try {
            return $this->versions->resolve($connectionName);
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * The header's version string, marked when the run reasons from an unsupported version, or from
     * one newer than the driver's rules were measured against.
     *
     * Loud on purpose: a notice a reader scrolls past defeats the whole point, because acting
     * on the report is exactly what this warns against.
     *
     * The second mark is quieter, and so is its premise. Above the newest measured version the
     * rules are applied as written and their verdicts stand; the mark says which release they
     * describe. The driver is null on the paths that stop before one is resolved, and those carry
     * neither mark.
     */
    private function headerVersion(ResolvedServerVersion $resolvedVersion, ?DriverResolutionFailure $floorFailure, ?Driver $driver): string
    {
        $version = $resolvedVersion->headerVersion();

        if ($floorFailure?->reason !== DriverResolutionReason::VersionBelowFloor) {
            return new MeasuredServerVersion()->headerVersion($driver, $resolvedVersion->version, $version);
        }

        return sprintf(
            '%s — below the supported floor of %s: every finding in this report may be wrong in both directions',
            $version,
            $floorFailure->placeholders['required'] ?? 'a supported version',
        );
    }

    /**
     * Whether the version this run reasons from clears the driver's floor.
     *
     * A pin is what every finding in a lint report describes, so the pin is what gets judged
     * when one is set. The other direction — a pin above a below-floor live server — is not
     * judged here, and that is not silence either: `LINT.VERSION_SKEW` already names both.
     *
     * Only asked when a version actually resolved. "No version at all" and "an unreadable pin"
     * are different cases, and both already carry notices of their own; a floor verdict on top
     * would be the same gap reported twice under a second name.
     *
     * The raw string goes in on both paths, never the normalized form. A MariaDB banner normalizes
     * to a plain number below every floor SQLens has, so a normalized input makes the floor unit's
     * attribution guard blind and it reports "upgrade your MySQL" about a product the operator does
     * not run.
     *
     * Found by the wiring proof rather than by reading, while a pin could still carry a vendor
     * suffix: six of its seven arms passed on a first version that handed the PARSED pin over here,
     * and the seventh — a project pinning `5.5.68-MariaDB` — produced exactly that wrong advice.
     * `parsePin` refuses every suffixed pin now, so such a pin no longer resolves and the floor is
     * never asked about it; the banner is where the raw string still decides. Handing it over raw
     * costs nothing, because the floor unit parses whatever it is given.
     */
    private function floorFailure(Driver $driver, ResolvedServerVersion $resolvedVersion, ?string $banner, ?string $pin): ?DriverResolutionFailure
    {
        if (! $resolvedVersion->isResolved()) {
            return null;
        }

        // Both sides are non-empty whenever the version RESOLVED — an assumed source means a pin
        // was read and parsed, a detected one means a banner was. The emptiness check is therefore
        // a type narrowing rather than a behavior, and it lives inside the expression instead of
        // as its own branch: as a statement it was a line no test could ever reach, and an
        // unreachable line in a 100%-coverage repo is a claim nobody can honor.
        $judged = $resolvedVersion->source === VersionSource::Assumed ? $pin : $banner;

        $failure = is_string($judged) && $judged !== '' ? new ServerVersionFloor()->check($driver, $judged) : null;

        // Only a genuine below-floor verdict is reported from here. The floor unit also refuses to
        // judge a banner it cannot attribute — but on this path that refusal cannot arrive:
        //
        //   · a pin cannot carry a vendor suffix at all (`parsePin` rejects every suffixed string,
        //     measured, so an unattributable pin never resolves and the floor is never asked), and
        //   · a detected banner naming another engine is the ENGINE check's business, and that
        //     check runs first — it refuses the run before this notice could be built.
        //
        // Reporting it anyway would mean carrying a message for a state this path cannot reach,
        // and the coverage gate is right to call that out rather than let it sit. The AUDIT path
        // keeps the case, because there it is genuinely reachable and genuinely proven.
        return $failure?->reason === DriverResolutionReason::VersionBelowFloor ? $failure : null;
    }

    /**
     * The pin string as the project WROTE it — flag first, then config, exactly the precedence
     * the resolver applies.
     *
     * Raw on purpose: this is the value the floor unit has to see in order to recognize that it
     * describes another engine. Re-derived here rather than threaded because the resolver keeps
     * only the parsed form, and parsing is the very thing that loses the evidence.
     */
    private function configuredPin(?string $assumeServerVersion): ?string
    {
        if (is_string($assumeServerVersion) && $assumeServerVersion !== '') {
            return $assumeServerVersion;
        }

        $configured = $this->config->get('sqlens.assume_server_version');

        return is_string($configured) && $configured !== '' ? $configured : null;
    }

    /** The connection's configured driver key, for driver-aware version parsing. */
    private function driverKey(string $connectionName): string
    {
        $driver = EffectiveConnectionConfig::driverForConnection($this->config, $connectionName);

        return is_string($driver) ? $driver : 'unknown';
    }

    /**
     * A version-dependent rule the run could not judge, because no server version could
     * be determined (a fast-path run without a pin, an unreachable server). It carries
     * the rule's own id and metadata — a reader sees which rule was left unchecked and
     * why, and the level and severity axes stay separate — with a named reason that
     * points at the pin, never a silent skip and never a guessed default.
     *
     * The advice follows the cause. Telling someone to pin `assume_server_version` when
     * they already did, and it is the pin that is broken, sends them round in a circle
     * looking for a setting they are staring at.
     */
    private function versionUndeterminedFinding(Rule $rule, ResolvedServerVersion $resolvedVersion, string $connectionName, SubjectContext $subjectContext): Finding
    {
        $advice = $resolvedVersion->unreadablePin === null
            ? 'Pin assume_server_version to check it deterministically.'
            : sprintf('The assume_server_version pin "%s" could not be read as a version; correct it to check this deterministically.', $resolvedVersion->unreadablePin);

        return Finding::undetermined(
            $rule->id(),
            $rule->messagePrefix(),
            sprintf('%s is version-dependent, but no server version could be determined, so it was not evaluated. %s', $rule->id(), $advice),
            UndeterminedReason::UnknownServerVersion,
            Location::inCallsite($rule->id(), 0, 'connection '.$connectionName, $this->projectRoot()),
            $rule->category(),
            $rule->level(),
            $rule->stability(),
            $rule->documentationUrl(),
            $subjectContext,
            $rule->severity(),
        );
    }

    /**
     * A statistics-dependent rule the run could not judge, because statistics are on
     * but no reader is available in this build. It carries the rule's own id and
     * metadata — a reader sees which rule was left unchecked and why — with the named
     * `StatisticsUnavailable` reason, never a silent skip and never a guessed pass.
     */
    private function statisticsUnavailableFinding(Rule $rule, string $connectionName, SubjectContext $subjectContext): Finding
    {
        return Finding::undetermined(
            $rule->id(),
            $rule->messagePrefix(),
            sprintf('%s reasons about the server statistics, and this run has no statistics reader: a lint run reads migration source and opens no catalog session. Run it under sqlens:audit or sqlens:predeploy, which do.', $rule->id()),
            UndeterminedReason::StatisticsUnavailable,
            Location::inCallsite($rule->id(), 0, 'connection '.$connectionName, $this->projectRoot()),
            $rule->category(),
            $rule->level(),
            $rule->stability(),
            $rule->documentationUrl(),
            $subjectContext,
            $rule->severity(),
        );
    }

    /** The version-skew finding: the pin disagreed with the connected server. */
    private function skewFinding(ResolvedServerVersion $resolvedVersion, string $connectionName, SubjectContext $subjectContext): Finding
    {
        // Both are non-null whenever hasSkew() holds; the throws guard that invariant.
        $pin = $resolvedVersion->version ?? throw new LogicException('A skew without an assumed version is unconstructible.');
        $detected = $resolvedVersion->skewDetected ?? throw new LogicException('A skew without a detected version is unconstructible.');

        return Finding::undetermined(
            RunnerNotice::VersionSkew->value,
            RunnerNotice::MESSAGE_PREFIX,
            sprintf('The assumed server version %s disagrees with the version the connected server reported (%s); the result reflects the pin, not the live instance.', $pin->toString(), $detected->toString()),
            UndeterminedReason::AssumedVersionSkew,
            Location::inCallsite('assume_server_version', 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::VersionSkew->category(),
            RunnerNotice::VersionSkew->level(),
            RunnerNotice::VersionSkew->stability(),
            RunnerNotice::VersionSkew->documentationUrl(),
            $subjectContext,
        );
    }

    /**
     * The `assume_server_version` pin could not be read as a version.
     *
     * Reported under its own id rather than folded into the per-rule undetermined
     * findings, because it is true of the RUN and not of any one rule: it is worth
     * saying even when nothing version-dependent was active, and it is the one line
     * that names the actual fix. Nothing is assumed in its place — falling back to the
     * detected version or to the supported baseline would let a project keep believing
     * it audits against a fixed version while every run reasons about something else.
     */
    private function unreadablePinFinding(string $pin, string $connectionName, SubjectContext $subjectContext): Finding
    {
        return Finding::undetermined(
            RunnerNotice::VersionPinUnreadable->value,
            RunnerNotice::MESSAGE_PREFIX,
            sprintf('The assume_server_version pin "%s" could not be read as a version, and nothing was assumed in its place; version-dependent rules could not be evaluated.', $pin),
            UndeterminedReason::UnreadableServerVersionPin,
            Location::inCallsite('assume_server_version', 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::VersionPinUnreadable->category(),
            RunnerNotice::VersionPinUnreadable->level(),
            RunnerNotice::VersionPinUnreadable->stability(),
            RunnerNotice::VersionPinUnreadable->documentationUrl(),
            $subjectContext,
        );
    }

    /**
     * The below-floor notice — an `undetermined`, never a `fail`.
     *
     * A fail would say the schema is wrong. Nothing about the schema is wrong: what is
     * uncertain is whether this package's verdicts apply to this server, and the third value
     * exists for exactly that distinction. Under `strict_undetermined` it lifts the run to
     * exit 3, which is the pipeline's way of asking a human — never exit 1, which would tell
     * a pipeline the migrations breached a gate.
     */
    private function belowFloorFinding(DriverResolutionFailure $failure, VersionSource $source, string $connectionName, SubjectContext $subjectContext): Finding
    {
        return Finding::undetermined(
            RunnerNotice::ServerBelowFloor->value,
            RunnerNotice::MESSAGE_PREFIX,
            $this->belowFloorMessage($failure, $source),
            $failure->undeterminedReason(),
            Location::inCallsite('server_version', 0, 'connection '.$connectionName, $this->projectRoot()),
            RunnerNotice::ServerBelowFloor->category(),
            RunnerNotice::ServerBelowFloor->level(),
            RunnerNotice::ServerBelowFloor->stability(),
            RunnerNotice::ServerBelowFloor->documentationUrl(),
            $subjectContext,
        );
    }

    /**
     * What the reader is told, and it has to be enough to act on.
     *
     * Both directions are named on purpose. "Your server is old" invites the reader to
     * discount the report as over-cautious, when the real exposure is symmetric: a rule may
     * flag behavior this server does not have, and may stay silent about behavior it does.
     * Which of the two happened cannot be known from here, so both are stated.
     *
     * There is only one arm, and that is the caller's doing rather than a simplification: it
     * hands over a below-floor verdict and nothing else, because the other outcomes of the floor
     * unit cannot arrive on this path. See {@see self::floorFailure()} for why.
     */
    private function belowFloorMessage(DriverResolutionFailure $failure, VersionSource $source): string
    {
        $reasoned = $source === VersionSource::Assumed
            ? 'the version this run was pinned to'
            : 'the server this run reached';

        // The two versions come from the failure's own placeholder map rather than from a
        // second parse: it is the one place that already holds both, and re-deriving them
        // here is how the message and the header start to disagree.
        $required = $failure->placeholders['required'] ?? 'a supported version';
        $detected = $failure->placeholders['detected'] ?? 'an older version';

        return sprintf(
            'SQLens supports %s and above; %s reports %s. The findings below were still produced, and they '
            .'may be wrong in both directions — a rule may flag behavior this server does not have, and may '
            .'stay silent about behavior it does. Upgrade the server, or raise the assume_server_version pin '
            .'to a supported version, before treating this report as authoritative.',
            $required,
            $reasoned,
            $detected,
        );
    }

    private function projectRoot(): string
    {
        return $this->app->basePath();
    }

    /**
     * A notice when a baseline is configured and its file is missing.
     *
     * An empty baseline and an absent one produce the same report, and they mean opposite things:
     * one is a project that accepts nothing, the other is a project whose accepted findings have
     * all come back at once. The reader sees a wall of new findings either way.
     *
     * Not an error. `sqlens:baseline` has to be runnable before the file exists — that is how a
     * project creates one — so an absent file on a configured path is an ordinary state on the way
     * to having one, and the honest report is a notice rather than a refusal.
     *
     * @return list<Finding>
     */
    private function baselineAbsenceNotice(SubjectContext $subjectContext): array
    {
        if (! new ConfiguredBaseline($this->config, $this->projectRoot())->configuredButAbsent()) {
            return [];
        }

        $configured = $this->config->get('sqlens.baseline.path');
        $path = is_string($configured) ? $configured : '';
        $notice = RunnerNotice::BaselineAbsent;

        return [Finding::undetermined(
            $notice->value,
            RunnerNotice::MESSAGE_PREFIX,
            sprintf(
                'a baseline is configured at "%s" and no file is there, so this run accepted nothing — which '
                .'is also what a project with no baseline looks like. Every finding the baseline had accepted '
                .'is in this report. The path is resolved from the application root; if the baseline has not '
                .'been created yet, sqlens:baseline creates it and this goes away.',
                $path,
            ),
            UndeterminedReason::BaselineAbsent,
            Location::inCallsite('baseline:'.$path, 0, $notice->value, $this->projectRoot()),
            $notice->category(),
            $notice->level(),
            $notice->stability(),
            $notice->documentationUrl(),
            $subjectContext,
        )];
    }
}
