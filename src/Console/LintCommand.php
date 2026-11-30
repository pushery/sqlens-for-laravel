<?php

declare(strict_types=1);

namespace Pushery\SQLens\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Translation\Translator;
use Pushery\SQLens\Capture\Shadow\GuardDecision;
use Pushery\SQLens\Capture\Shadow\ShadowProvisioningConnection;
use Pushery\SQLens\Capture\SingleFileFailure;
use Pushery\SQLens\Contracts\Reporter;
use Pushery\SQLens\Drivers\DriverManager;
use Pushery\SQLens\Drivers\DriverResolutionFailure;
use Pushery\SQLens\Drivers\EffectiveConnectionConfig;
use Pushery\SQLens\Drivers\UnsupportedDriverMessage;
use Pushery\SQLens\Exceptions\UnknownReporterFormat;
use Pushery\SQLens\Lint\LintPaths;
use Pushery\SQLens\Lint\LintRunner;
use Pushery\SQLens\Lint\ShadowClearance;
use Pushery\SQLens\Reporting\Console\ConsoleReporter;
use Pushery\SQLens\Reporting\ReporterManager;
use Pushery\SQLens\Reporting\ReportText;
use Pushery\SQLens\Rules\ServerVersion;
use Pushery\SQLens\Subjects\CaptureMode;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `sqlens:lint` — the backbone of the lint suite. It is deliberately thin: it
 * translates options into a run and a run's result into a report, and owns no
 * pipeline logic of its own. The whole resolve → capture → canonicalize → rule →
 * report pipeline lives in the LintRunner, so the command stays driver-free and the
 * same logic is reachable without a console.
 *
 * Three promises reach the exit code, not just the screen: an unsupported engine
 * returns the misconfiguration code with a translated message (and no per-migration
 * noise), an undetermined run in strict mode never returns 0, and a gate breach
 * returns the findings code — the three-valued verdict all the way out.
 *
 * The report goes to STDOUT (or `--output`), and everything else — a warning, an
 * unsupported message, a bad-format error — goes to STDERR, so `--format=json`
 * leaves STDOUT with nothing but the JSON document a pipeline can parse.
 */
#[AsCommand(name: 'sqlens:lint')]
final class LintCommand extends Command
{
    use ResolvesDebtMode;
    use ResolvesProfile;
    use ResolvesStrictTools;
    use SharesRunOptions;
    use ValidatesConfig;

    /** @var string */
    protected $signature = 'sqlens:lint
        {--connection= : The database connection to lint; defaults to the resolved sqlens/default connection}
        {--path=* : A migration path whose PENDING migrations to lint; repeatable. Nothing is pending once they have all run, and such a run reports LINT.NO_MIGRATIONS_READ rather than clean. Defaults to the application’s registered migration paths}
        {--file=* : Lint these migration files and nothing else — the DB-free fast path for pre-commit hooks; repeatable. Each must be inside a configured migration path}
        {--profile= : The environment profile — local, ci, or predeploy. Overrides SQLENS_PROFILE and the configured profile}
        {--level= : The cumulative strictness level 0–9 (defaults to the configured level); security rules run at any level}
        {--category=* : Scope the run to these categories; repeatable and comma-separable (defaults to the configured set; empty = all)}
        {--min-severity= : The security severity floor for this run (info|low|medium|high|critical, or none to report without blocking); beats the profile and the config}
        {--format= : The report format — console, json, github, sarif, or agent (defaults to the configured format)}
        {--show-remediation : Expand the fix sequence under each console finding instead of the one-line hint; console format only}
        {--output= : Write the report to this file instead of STDOUT}
        {--assume-server-version= : Reason about this server version instead of the detected one — the determinism pin for CI}
        {--strict-tools : Treat a missing external tool as an error, not a degradation (overrides the configured strict_tools)}
        {--no-strict-tools : Treat a missing external tool as a degradation (overrides the configured strict_tools)}
        {--pretend : Collect each migration’s SQL without executing it (the default, do-no-harm mode)}
        {--shadow : Run each migration for real against a throwaway shadow database (behind the production guard)}
        {--roundtrip : Replay up → down → up in the throwaway database to test that down() is a real inverse (shadow only)}
        {--force : Confirm a shadow run without being asked; it never overrides the allowed-environment check}
        {--debt= : What to do with the migration debt account — check (the default: compare and report, write nothing) or record (compare, report, and write the reconciled ledger back)}';

    /** @var string */
    protected $description = 'Lint the pending migrations of a connection for unsafe schema changes.';

    public function handle(LintRunner $runner, ReporterManager $reporters, Translator $translator, Repository $config, ShadowClearance $clearance, DriverManager $drivers): int
    {
        // Before the reporter, before the profile, before anything opens a connection: is the
        // configuration one this package understands at all? An unknown key is a key that gets
        // IGNORED, and ignoring is silent — a `levl: 3` typo produces a green run that checked
        // less, and nothing on screen says so. The machinery for this existed and was tested from
        // the day it was written; what it never had was a caller.
        if ($this->refusesInvalidConfig()) {
            return ExitCode::Misconfiguration->value;
        }

        // Resolve the reporter and the output stream before the run, so an unknown
        // format or an unwritable output file fails fast as a misconfiguration without
        // capturing anything.
        $format = $this->option('format');

        try {
            $reporter = $reporters->reporter(is_string($format) && $format !== '' ? $format : null);

            // Console only, and the `instanceof` says so honestly rather than hiding it. The other
            // four formats carry the whole payload already — JSON and agent by design, SARIF and
            // GitHub by a documented refusal — so a switch that "worked" for them would either do
            // nothing or promise something the format does not offer.
            if ($this->option('show-remediation') === true && $reporter instanceof ConsoleReporter) {
                $reporter = $reporter->showingRemediationSteps();
            }
        } catch (UnknownReporterFormat $exception) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.unknown_format', [
                'format' => $exception->requested,
                'available' => implode(', ', $exception->available),
            ]));

            return ExitCode::Misconfiguration->value;
        }

        $output = $this->reportOutput();

        if (! $output instanceof OutputInterface) {
            return ExitCode::Misconfiguration->value;
        }

        // The lint half of the same hazard. `--output` is open and therefore already truncated, and
        // the command returns early from many places after this point: a bad profile, level or
        // category, a `--file` or `--roundtrip` refusal and an unreadable baseline among them. Every
        // one of them used to leave a zero-byte report behind that reads like a clean run. The
        // `finally` covers them all, a return added later included.
        $reported = false;

        try {
            return $this->lint($runner, $reporter, $translator, $config, $clearance, $drivers, $output, $reported);
        } finally {
            $reported ? $this->closeReportOutput($output) : $this->discardReportOutput($output);
        }
    }

    /**
     * The run itself, once the reporter and the output stream stand.
     *
     * Split out so the caller's `finally` covers every exit from it — including the ones that
     * return before a single migration is read.
     */
    private function lint(
        LintRunner $runner,
        Reporter $reporter,
        Translator $translator,
        Repository $config,
        ShadowClearance $clearance,
        DriverManager $drivers,
        OutputInterface $output,
        bool &$reported,
    ): int {
        // The active profile is resolved before the run — flag over SQLENS_PROFILE over
        // config over the built-in default — and an unknown or empty value is named,
        // never a silent fall back to the lenient default that would let a run believe
        // it was strict when it was not. A valid selection is written to config, so the
        // header and the profile overrides all see the profile the user chose.
        $profile = $this->resolveProfile($config);

        if (! $profile->isValid()) {
            $this->stderr()->writeln($this->profileRejectionMessage($profile));

            return ExitCode::Misconfiguration->value;
        }

        // An out-of-range or non-numeric level is a misconfiguration named before the
        // run, not a value quietly clamped into something the user did not ask for.
        $level = $this->validatedLevel();

        if ($level === false) {
            return ExitCode::Misconfiguration->value;
        }

        $categoryValues = $this->validatedCategories();

        if ($categoryValues === false) {
            return ExitCode::Misconfiguration->value;
        }

        // The severity floor, layered ON TOP of the profile the concern above already baked into the
        // config — which is what makes the precedence config → profile → flag hold without the
        // threshold traveling twice. Written to the key every reader consults rather than passed
        // as a parameter, for the same reason the resolved profile is.
        $minSeverity = $this->validatedMinSeverity();

        if ($minSeverity === false) {
            return ExitCode::Misconfiguration->value;
        }

        if ($minSeverity !== null) {
            $config->set('sqlens.security.min_severity', $minSeverity);
        }

        // The --file fast path is pretend-only, and it takes as many files as you name.
        //
        // The option is declared VALUE_IS_ARRAY, and its `--help` line says "(multiple values
        // allowed)", so several files are one run. A pre-commit hook over several staged migrations
        // is the use case the description itself names, and one artisan boot per file would cost
        // about half a second each.
        $rawFiles = $this->option('file');

        // Declared `--file=*`, so this is an array by construction; only emptiness is a real
        // question here.
        $files = array_values(array_filter($rawFiles, is_string(...)));

        if ($files !== [] && $this->option('shadow') === true) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.file_shadow_conflict'));

            return ExitCode::Misconfiguration->value;
        }

        // The debt mode, named before the run like every other flag whose wrong value would
        // otherwise be quietly reinterpreted. `check` is the default because an ordinary lint must
        // not edit a committed file — a tool that put its own opinion into version control without
        // being asked is one whose next diff nobody trusts.
        $debt = $this->validatedDebtMode();

        if ($debt === false) {
            return ExitCode::Misconfiguration->value;
        }

        // The pin flag, read the strict way the run reads a pin and the validator reads the setting.
        // A pin the run cannot read would leave every version-dependent rule undetermined behind
        // exit 0, so a value such as `18.x` is named here, before anything runs.
        $assume = $this->option('assume-server-version');

        if (is_string($assume) && $assume !== '' && ! ServerVersion::parsePin($assume, 'assumed') instanceof ServerVersion) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.invalid_assume_server_version', ['version' => $assume]));

            return ExitCode::Misconfiguration->value;
        }

        $connection = $this->option('connection');
        $roundtrip = $this->option('roundtrip') === true;

        // `--pretend` is read, not only declared. Ignored, `--pretend --shadow` would run in shadow
        // mode and create and drop a database while the operator had asked, in as many words, for
        // the do-no-harm one.
        //
        // That is the silent drop the block below refuses for `--roundtrip` — "none of them is a
        // silent drop of the flag, which would let a user believe a roundtrip happened" — and it is
        // the flag a cautious script appends because it is cautious. An alias that sets it, a habit
        // from another tool, a pipeline that spells the default out: each of them would turn into a
        // database-creating run.
        //
        // Refused rather than made to win over `--shadow`. Two flags naming opposite modes is a
        // user who believes something about this run that is not true, and picking one for them
        // leaves the belief in place.
        if ($this->option('pretend') === true && $this->option('shadow') === true) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.pretend_shadow_conflict'));

            return ExitCode::Misconfiguration->value;
        }

        // --roundtrip is locked to shadow mode in CODE, not by documentation. It
        // replays down() for real, which is destructive by design, so it exists only
        // where a database may be broken: the throwaway one it creates itself. Each
        // refusal is named before anything runs — and none of them is a silent drop of
        // the flag, which would let a user believe a roundtrip happened.
        if ($roundtrip) {
            $refusal = match (true) {
                $files !== [] => 'roundtrip_file_conflict',
                $this->option('shadow') !== true => 'roundtrip_requires_shadow',
                is_string($connection) && $connection !== '' => 'roundtrip_connection_conflict',
                default => null,
            };

            if ($refusal !== null) {
                $this->stderr()->writeln($this->translate('sqlens::messages.commands.'.$refusal));

                return ExitCode::Misconfiguration->value;
            }
        }

        $shadow = $files === [] && $this->option('shadow') === true;

        // Shadow mode creates and drops a database, so the production guard decides
        // before anything is built — and its decision is passed down rather than
        // re-derived, so there is exactly one guard. A blocked decision still runs:
        // the captor turns it into a named undetermined per migration, which is the
        // honest report of a run that was not allowed, never a silent nothing.
        $guard = $shadow ? $this->guardDecision($clearance, $drivers, $config, $connection) : null;

        $outcome = $runner->run(
            is_string($connection) ? $connection : null,
            $this->migrationPaths($config),
            $shadow ? CaptureMode::Shadow : CaptureMode::Pretend,
            is_string($assume) && $assume !== '' ? $assume : null,
            $level,
            $categoryValues,
            strictTools: $this->strictToolsOverride(),
            files: $files,
            guard: $guard,
            roundtrip: $roundtrip,
            debt: $debt,
        );

        // A baseline that cannot be read stops the run, named, with the misconfiguration exit. The
        // alternative is what this used to do: treat it as empty, so every accepted finding comes
        // back at once and the reader sees a wall of new findings with nothing saying the file was
        // unreadable. Loud for the wrong reason is not better than quiet.
        if ($outcome->unreadableBaseline !== null) {
            $this->stderr()->writeln($outcome->unreadableBaseline);

            return $outcome->exitCode->value;
        }

        // A --file that did not resolve to a migration is a named misconfiguration, and the outcome
        // carries which one: with several named, the reason without the path sends a reader to the
        // first file in the list, which is usually not the one that failed.
        if ($outcome->fileFailure instanceof SingleFileFailure) {
            $this->stderr()->writeln($this->translate($outcome->fileFailure->translationKey(), ['file' => (string) $outcome->fileFailurePath]));

            return $outcome->exitCode->value;
        }

        $failure = $outcome->unsupported;

        if ($failure instanceof DriverResolutionFailure) {
            // An unsupported engine is a message, not a finding: nothing was linted, so
            // there is nothing to report — only to say why, translated and safe to paste.
            $driver = EffectiveConnectionConfig::driverForConnection($config, $outcome->connectionName);

            $this->stderr()->writeln(new UnsupportedDriverMessage($translator)->for(
                $failure,
                $outcome->connectionName,
                is_string($driver) ? $driver : 'unknown',
            ));

            return $outcome->exitCode->value;
        }

        // What the shadow setup said beyond the reason each result carries: who holds the template,
        // which line of the dump could not be split, which dump directive the replay did not run. A
        // person reads it here, and no report compares it. Raw, because it quotes what the server
        // and the dump said.
        ReportText::lines($this->stderr(), $outcome->shadowNotes);

        $reporter->report($outcome->result, $outcome->context, $output);
        $reported = true;

        return $outcome->exitCode->value;
    }

    /**
     * The production guard's decision for a shadow run.
     *
     * The GATHERING moved to {@see ShadowClearance}, because a second caller — the MCP tool — needs
     * the same verdict and a second gathering would be a second answer to "which environments are
     * allowed". What stays here is the part that is genuinely the command's: `--force`, whether a
     * terminal is attached, and the question a person can answer.
     *
     * A non-interactive run without `--force` is refused rather than assumed-yes.
     *
     * The name comes from {@see DriverManager::defaultConnectionName()}, the same resolver the run
     * uses, and that is load-bearing twice over: the guard has to judge the connection the run
     * addresses, and the sentence below has to name it to the person being asked. Reading
     * `database.default` here could name a different database in the question than the run would
     * create on — an informed yes that was not informed about the right thing.
     *
     * For the same reason the question names a second connection when there is one: with
     * `capture.shadow.connection` or `capture.shadow.direct_connection` set, the throwaway database is
     * created and dropped there, not on the connection being linted, and the resolver the provisioner
     * is built from says which.
     *
     * @param  mixed  $connection  the connection the option names, as the console hands it over
     */
    private function guardDecision(ShadowClearance $clearance, DriverManager $drivers, Repository $config, mixed $connection): GuardDecision
    {
        $connectionName = is_string($connection) && $connection !== ''
            ? $connection
            : $drivers->defaultConnectionName();

        $force = $this->option('force') === true;
        $interactive = $this->input->isInteractive();

        return $clearance->decide(
            $connectionName,
            $force,
            $interactive,
            // Only asked when it can change the answer: --force is already the explicit
            // yes, and a non-interactive run has nobody to ask.
            $force || ! $interactive
                ? false
                : $this->confirm($this->shadowQuestion($connectionName, ShadowProvisioningConnection::for($config, $connectionName))),
        );
    }

    /** The question for a shadow run on $connectionName whose throwaway database is built on $provisioning. */
    private function shadowQuestion(string $connectionName, string $provisioning): string
    {
        return $provisioning === $connectionName
            ? $this->translate('sqlens::messages.shadow.confirm', ['connection' => $connectionName])
            : $this->translate('sqlens::messages.shadow.confirm_elsewhere', ['connection' => $connectionName, 'provisioning' => $provisioning]);
    }

    /**
     * The migration paths to lint: the repeated `--path` options, else `sqlens.lint_paths`, else
     * null (the runner's default), in the one order `LintPaths` keeps for this command and
     * `sqlens:baseline`. Null is not an empty list — an empty list means "explicitly no paths"
     * and skips; null means "the app's defaults".
     *
     * @return list<string>|null
     */
    private function migrationPaths(Repository $config): ?array
    {
        // No `is_array()` guard: the option is declared `--path=*`, so Symfony hands back an
        // array or nothing else. A check PHPStan can prove always true is a branch no test can
        // reach and no reader can trust — it reads as defensiveness while defending nothing.
        $paths = array_values(array_filter($this->option('path'), is_string(...)));

        return new LintPaths($config)->for($paths);
    }
}
