<?php

declare(strict_types=1);

namespace Pushery\SQLens\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Translation\Translator;
use Pushery\SQLens\Drivers\DriverResolutionFailure;
use Pushery\SQLens\Drivers\EffectiveConnectionConfig;
use Pushery\SQLens\Drivers\UnsupportedDriverMessage;
use Pushery\SQLens\Exceptions\UnreadableBaseline;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Findings\LocationKind;
use Pushery\SQLens\Findings\Outcome;
use Pushery\SQLens\Findings\Result;
use Pushery\SQLens\Format\SafeFileWriter;
use Pushery\SQLens\Lint\LintOutcome;
use Pushery\SQLens\Lint\LintPaths;
use Pushery\SQLens\Lint\LintRunner;
use Pushery\SQLens\Reporting\Baseline\BaselineEntry;
use Pushery\SQLens\Reporting\Baseline\BaselineFile;
use Pushery\SQLens\Reporting\Baseline\BaselineSerializer;
use Pushery\SQLens\Reporting\Baseline\BaselineSubject;
use Pushery\SQLens\Reporting\Baseline\ConfiguredBaseline;
use Pushery\SQLens\Reporting\Baseline\FindingFingerprint;
use Pushery\SQLens\Subjects\CaptureMode;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `sqlens:baseline` — freeze the current findings into a repo file so an existing
 * project can adopt SQLens without drowning in its first run: from then on the
 * linter reports only what is new.
 *
 * The baseline is a REPO ARTIFACT, never a database write — primum non nocere holds
 * here as everywhere. The file the command writes is deterministic by construction
 * (the serializer sorts stably, one finding per line, a trailing newline, no
 * timestamp/host/absolute path), so two runs on the same state produce byte-
 * identical output and a merge conflict between two branches resolves line by line.
 *
 * Only FAIL findings are frozen. An undetermined is never suppressed by a baseline
 * (a check that could not run is not a finding somebody accepted — see
 * BaselineSuppressionSource), and a pass is not gated, so neither belongs in the
 * accepted-findings ledger.
 *
 * `--update` merges the current fails into an existing baseline (additive: a
 * finding already recorded stays, a new one is added, a fixed one is left in place
 * until a fresh write drops it); a bare run writes the current state. `--dry-run`
 * reports what would be written without touching the file. An unreadable existing
 * baseline — a hand-broken JSON, an unknown schema version — is a named
 * misconfiguration, never a silent overwrite. Nor does a run that judged no
 * migration overwrite anything: it has no findings to freeze, so the file is left
 * as it is and the run's reason is named.
 */
#[AsCommand(name: 'sqlens:baseline')]
final class BaselineCommand extends Command
{
    use ResolvesProfile;
    use ValidatesConfig;

    /** @var string */
    protected $signature = 'sqlens:baseline
        {--connection= : The database connection to lint; defaults to the resolved sqlens/default connection}
        {--path=* : A migration path whose PENDING migrations to lint; repeatable. Nothing is pending once they have all run, and such a run reports LINT.NO_MIGRATIONS_READ rather than clean. Defaults to the application’s registered migration paths}
        {--profile= : The environment profile — local, ci, or predeploy. Overrides SQLENS_PROFILE and the configured profile}
        {--update : Merge the current findings into the existing baseline instead of replacing it}
        {--dry-run : Report what would be written without touching the file}';

    /** @var string */
    protected $description = 'Freeze the current findings into a baseline file so future runs report only new ones.';

    public function handle(LintRunner $runner, Translator $translator, Repository $config, BaselineSerializer $serializer): int
    {
        // First, before the reporter, before the profile, before anything opens a connection. A
        // misconfiguration that surfaces after twenty seconds of catalog reading is one people
        // check for less often — and a key this package does not know is one it IGNORES, silently.
        if ($this->refusesInvalidConfig()) {
            return ExitCode::Misconfiguration->value;
        }

        // The active profile is resolved the same way here as in the lint command —
        // flag over SQLENS_PROFILE over config over the default — so a baseline is
        // frozen under the same environment profile a lint run would apply, and an
        // unknown value is named rather than silently defaulted.
        $profile = $this->resolveProfile($config);

        if (! $profile->isValid()) {
            $this->stderr()->writeln($this->profileRejectionMessage($profile));

            return ExitCode::Misconfiguration->value;
        }

        // The write target is resolved before the run: a baseline with nowhere to go
        // is a misconfiguration named up front, not after a wasted capture.
        $path = $this->resolvePath($config);

        if ($path === null) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_no_path'));

            return ExitCode::Misconfiguration->value;
        }

        $connection = $this->option('connection');
        // applyBaseline: false — this command writes the baseline, so it must see every
        // finding, not the ones the previous baseline already accepted (which would make
        // a second run freeze an empty file). Config and annotation suppression still
        // apply: a finding handled by those needs no baselining.
        $outcome = $runner->run(is_string($connection) ? $connection : null, $this->migrationPaths($config), CaptureMode::Pretend, applyBaseline: false);

        // An unsupported engine linted nothing, so there is nothing to baseline —
        // the same named misconfiguration the lint command returns.
        if ($outcome->isUnsupported()) {
            $failure = $outcome->unsupported;
            $driver = EffectiveConnectionConfig::driverForConnection($config, $outcome->connectionName);

            // isUnsupported() guarantees the failure is present; the guard keeps the type honest.
            if ($failure instanceof DriverResolutionFailure) {
                $this->stderr()->writeln(new UnsupportedDriverMessage($translator)->for(
                    $failure,
                    $outcome->connectionName,
                    is_string($driver) ? $driver : 'unknown',
                ));
            }

            return $outcome->exitCode->value;
        }

        // Every other run that judged no migration has nothing to baseline either, and freezing it
        // is not harmless: a write REPLACES the file, so the empty list of a run that read nothing
        // deletes every finding the project accepted, and the next lint reports them all as new
        // without a word about why. So nothing is written, in any mode, and the run's own words
        // say why.
        $unjudged = $this->unjudged($outcome);

        if ($unjudged instanceof ExitCode) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_unjudged', ['path' => $path]));

            foreach ($this->reasons($outcome) as $reason) {
                $this->stderr()->writeln($reason);
            }

            return $unjudged->value;
        }

        $entries = $this->entriesFrom($outcome->result);

        // --update reads the existing file and merges; an unreadable one is named,
        // never silently replaced (that would discard a project's accepted findings).
        if ($this->option('update') === true && is_file($path)) {
            try {
                $existing = $serializer->readFile($path, $path);
            } catch (UnreadableBaseline $failure) {
                $this->stderr()->writeln($failure->getMessage());

                return ExitCode::Misconfiguration->value;
            }

            $entries = $this->merge($existing->entries, $entries);
        } elseif (is_file($path)) {
            // A plain write replaces what this run judged and nothing else. The audit reads this file
            // too, and its entries, about catalog objects, are ones this command cannot derive. And
            // the run reads the pending migrations, so on a database where some have already run it
            // judged only the rest: replacing the file whole deleted every finding the project had
            // accepted about the others, and the next lint on a fresh database reported them as new.
            $entries = [...$entries, ...$this->entriesItCannotJudge($path, $serializer, $outcome->unreadMigrations)];
        }

        $baseline = BaselineFile::of($entries);
        $bytes = $serializer->serialize($baseline);

        if ($this->option('dry-run') === true) {
            $this->line(OutputFormatter::escape($this->translate('sqlens::messages.commands.baseline_dry_run', ['count' => count($baseline->entries), 'path' => $path])));

            return ExitCode::Clean->value;
        }

        // Written beside the file and renamed over it, so a run killed halfway or a full disk leaves
        // the accepted entries that were there rather than half of them.
        if (! SafeFileWriter::ensure($path, $bytes)) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_unwritable', ['path' => $path]));

            return ExitCode::Misconfiguration->value;
        }

        $this->line(OutputFormatter::escape($this->translate('sqlens::messages.commands.baseline_written', ['count' => count($baseline->entries), 'path' => $path])));

        return ExitCode::Clean->value;
    }

    /**
     * The entries of an existing file that this run did not judge and so must not drop: the ones
     * about catalog objects, which only the audit produces, and the ones about migrations the
     * project still has and this run did not read. Each keeping is said out loud.
     *
     * An entry about a migration the project no longer has is not kept: no run will read that
     * migration again, and a plain write is how the file sheds it.
     *
     * A file that cannot be read keeps nothing, and says so: a plain write replaces it, as it always
     * did, and entries somebody added by hand for the audit have to be added again.
     *
     * @param  list<string>  $unread  the migrations the project has that this run did not read, by name
     * @return list<BaselineEntry>
     */
    private function entriesItCannotJudge(string $path, BaselineSerializer $serializer, array $unread): array
    {
        try {
            $existing = $serializer->readFile($path, $path);
        } catch (UnreadableBaseline $failure) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_replaced_unreadable', ['path' => $path, 'reason' => $failure->getMessage()]));

            return [];
        }

        $catalog = array_values(array_filter(
            $existing->entries,
            static fn (BaselineEntry $entry): bool => $entry->kind === LocationKind::Catalog,
        ));
        $unreadEntries = array_values(array_filter(
            $existing->entries,
            static fn (BaselineEntry $entry): bool => $entry->kind === LocationKind::Migration && in_array($entry->subject, $unread, true),
        ));

        if ($catalog !== []) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_kept_catalog', ['count' => count($catalog), 'path' => $path]));
        }

        if ($unreadEntries !== []) {
            $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_kept_unread', ['count' => count($unreadEntries), 'path' => $path]));
        }

        return [...$catalog, ...$unreadEntries];
    }

    /**
     * The exit code for a run this command must not freeze, or null for one it may.
     *
     * Two shapes, and neither is recognized by its cause. A misconfiguration exit is the run
     * refusing, as `sqlens:lint` refuses it: a rule id in the ignore list that no rule carries, a
     * tool strict mode needs. A run whose subject count is unstated or zero judged no migration: it
     * stopped before the capture, at a server it could not reach or a migration table that is not
     * there, or it found nothing pending, which is the state of every database after `migrate`. The
     * count is the runner's own denominator, so a cause nobody has named yet is covered as well.
     * Such a run's answer is undetermined, and so is the baseline it would write, which is the exit
     * code it gets.
     */
    private function unjudged(LintOutcome $outcome): ?ExitCode
    {
        if ($outcome->exitCode === ExitCode::Misconfiguration) {
            return ExitCode::Misconfiguration;
        }

        return in_array($outcome->context->subjectCount, [null, 0], true)
            ? ExitCode::UndeterminedInStrictMode
            : null;
    }

    /**
     * Why a run judged nothing, in its own words, one indented line each: every finding it left in
     * place of a result, or the meaning of its exit code where it left none.
     *
     * Every finding rather than a chosen few, because a run that judged no migration holds no
     * finding about one. What it holds are its notes about itself — the skip, the refusal, the
     * empty pending set — and those are the reason.
     *
     * @return list<string>
     */
    private function reasons(LintOutcome $outcome): array
    {
        $reasons = array_map(
            static fn (Finding $finding): string => $finding->ruleId.': '.$finding->message,
            $outcome->result->findings,
        );

        return array_map(
            static fn (string $reason): string => '  '.$reason,
            $reasons === [] ? [$outcome->exitCode->description()] : $reasons,
        );
    }

    /**
     * The baseline file to write, anchored at the project root, or null.
     *
     * Anchored for the same reason the reader is: the config promises a repo-relative path and
     * the schema refuses an absolute one, so a raw path would put the file wherever the process
     * happened to be started — outside the repository the path exists to keep it portable within.
     */
    private function resolvePath(Repository $config): ?string
    {
        $configured = $config->get('sqlens.baseline.path');

        return is_string($configured) && $configured !== ''
            ? ConfiguredBaseline::anchored($configured, (string) $this->laravel->basePath())
            : null;
    }

    /**
     * The migration paths to lint: the repeated `--path` options, else `sqlens.lint_paths`, else
     * null (the runner's default), in the one order `LintPaths` keeps for this command and
     * `sqlens:lint`. A baseline written over other paths than the lint run reads would freeze
     * findings the run never sees, or miss the ones it reports.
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

    /**
     * The baseline entries for a result: one per FAIL finding, each fingerprinted by
     * rule id and location. Findings that carry no canonical statement (every finding
     * a run produces today — capture outcomes, pre-scan hits) have no statement
     * excerpt, so the excerpt is empty and the identity is (rule id, location); a
     * subject-rule finding will carry its canonical excerpt when the rule packs land.
     *
     * @return list<BaselineEntry>
     */
    private function entriesFrom(Result $result): array
    {
        $protos = [];

        foreach ($result->findings as $finding) {
            // Only a FAIL, and stated as an allowlist rather than as a list of exclusions. A
            // baseline is a record of things somebody looked at and decided to live with, and the
            // other three outcomes are not that: a pass has nothing to accept, an undetermined is a
            // question rather than a finding — accepting it would silence the answer along with the
            // question — and a not-applicable never happened on this instance at all. Written the
            // other way round, each new outcome would default INTO the file until somebody
            // remembered to exclude it.
            if ($finding->status->outcome !== Outcome::Fail) {
                continue;
            }

            $protos[] = [
                'fingerprint' => FindingFingerprint::ofFinding($finding),
                'ruleId' => $finding->ruleId,
                'subject' => BaselineSubject::label($finding->location),
                // The axis travels into the file. A baseline is a list of things somebody looked at
                // and decided to live with, and living with a level-2 idiom finding is a different
                // decision from living with a critical security one. Without these two fields a
                // reviewer reading the file a year later cannot tell which accepted entries deserve
                // a second look — and "everything in here was fine once" is how a baseline rots.
                'category' => $finding->category,
                'severity' => $finding->severity,
                // Which suite's entry this is. The audit reads this file too, and a lint entry
                // judged there looked stale — gone, delete the line — on every audit run.
                'kind' => $finding->location->kind,
            ];
        }

        return BaselineEntry::assign($protos);
    }

    /**
     * Merge new entries into the existing ones, additively: every existing entry is
     * kept, and a new entry is added only when its key is not already recorded, so a
     * repeated run never duplicates a finding already in the baseline.
     *
     * One existing entry is replaced, and each replacement is named: an entry whose key a current
     * finding matches but whose rule, category or severity says something else. Such an entry
     * suppresses nothing on a run, so keeping it would leave the finding visible for good while
     * the file still claimed to accept it. Rewriting it without a word would turn an acceptance
     * that misdescribed its finding into a real one that nobody read.
     *
     * @param  list<BaselineEntry>  $existing
     * @param  list<BaselineEntry>  $fresh
     * @return list<BaselineEntry>
     */
    private function merge(array $existing, array $fresh): array
    {
        $freshByKey = [];

        foreach ($fresh as $entry) {
            $freshByKey[$entry->key()] = $entry;
        }

        $seen = [];
        $merged = [];

        foreach ($existing as $entry) {
            $replacement = $freshByKey[$entry->key()] ?? null;

            if ($replacement instanceof BaselineEntry && $replacement->legible() !== $entry->legible()) {
                $this->stderr()->writeln($this->translate('sqlens::messages.commands.baseline_rewritten', [
                    'subject' => $entry->subject,
                    'recorded' => implode(', ', $entry->legible()),
                    'actual' => implode(', ', $replacement->legible()),
                ]));

                $entry = $replacement;
            }

            $merged[] = $entry;
            $seen[$entry->key()] = true;
        }

        foreach ($fresh as $entry) {
            if (! isset($seen[$entry->key()])) {
                $merged[] = $entry;
                $seen[$entry->key()] = true;
            }
        }

        return $merged;
    }

    /** The error stream — diagnostics go here, never onto STDOUT. */
    private function stderr(): OutputInterface
    {
        return $this->output->getErrorStyle();
    }
}
