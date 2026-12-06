<?php

declare(strict_types=1);

namespace Pushery\SQLens\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Translation\Translator;
use Illuminate\Filesystem\Filesystem;
use Pushery\SQLens\Contracts\MetadataRenderer;
use Pushery\SQLens\Generation\ActiveRuleResolver;
use Pushery\SQLens\Generation\AgentContextFormat;
use Pushery\SQLens\Generation\ArtifactFamily;
use Pushery\SQLens\Generation\ArtifactWriting;
use Pushery\SQLens\Generation\ClaudeRulesFile;
use Pushery\SQLens\Generation\GeneratedArtifact;
use Pushery\SQLens\Generation\MarkerBlock;
use Pushery\SQLens\Generation\MarkerBlockWriter;
use Pushery\SQLens\Generation\MetadataExporter;
use Pushery\SQLens\Generation\Renderers\ClaudeMarkdownRenderer;
use Pushery\SQLens\Generation\Renderers\CopilotInstructionsRenderer;
use Pushery\SQLens\Generation\Renderers\CursorRulesRenderer;
use Pushery\SQLens\Generation\RuleCatalogSnapshot;
use Pushery\SQLens\Generation\UnregisterableRenderer;
use Pushery\SQLens\Generation\UnresolvableRuleCatalog;
use Pushery\SQLens\ProjectPath;
use Pushery\SQLens\Reporting\Agent\Redactor;
use Pushery\SQLens\ShippedLocale;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * `sqlens:agent-rules` — write the project's ACTIVE rule set into its coding agents' context files,
 * so an agent knows the rule before it writes the migration rather than after the linter rejects it.
 *
 * ## What it touches, and what it cannot
 *
 * Repository files, and nothing else. No database is opened — this works on rule metadata and
 * configuration, so it runs in a fresh clone, in a CI image, and offline. A missing connection is
 * therefore not a reason for an undetermined result; there was never a question to leave open.
 *
 * ## `--check` and writing are one path
 *
 * The artifacts are produced identically either way; the only difference is whether the bytes reach
 * the disk. That is why the exporter is handed no filesystem and the writer returns content instead
 * of writing it — two paths for "check" and "write" would agree until they did not, and the
 * disagreement would be found by somebody whose green `--check` was wrong.
 *
 * ## The case `--check` exists for is the MISSING file
 *
 * It is the commonest state in a consuming project's CI — a fresh clone, or a target nobody ever
 * generated — and the easiest to answer wrongly, because the write path would create it. A
 * missing file and a file without the marked block are both DEVIATIONS, and in both cases nothing
 * is written. A `--check` that quietly created what it was asked to verify would make the
 * consistency promise worthless exactly where it is supposed to hold.
 *
 * ## `--target=all` means all AGENT targets
 *
 * It iterates the `agent_rules` family, never "everything registered". Other families exist on the
 * same registry and write elsewhere; `all` picking them up would put this package's own artifacts
 * into somebody else's repository.
 */
#[AsCommand(name: 'sqlens:agent-rules')]
final class AgentRulesCommand extends Command
{
    use ResolvesProfile;
    use ValidatesConfig;

    /**
     * The generator's own version, carried into every marker line and generated-file notice.
     *
     * Bumped when the artifact shape changes, not when the rules do — the catalog hash beside it
     * already answers "did the rules move", and two fields answering one question is how they end
     * up disagreeing.
     */
    public const string GENERATOR_VERSION = '1';

    /** @var string */
    protected $signature = 'sqlens:agent-rules
        {--connection= : The connection whose engine to describe; defaults to the resolved sqlens/default connection}
        {--target=all : Which agent context to write — claude, cursor, copilot, or all}
        {--output= : Write the artifact to this path, relative to the project root, instead of the target’s default; only with a single --target}
        {--check : Report whether every artifact is current, write nothing, and exit non-zero on a deviation}
        {--dry-run : Print what would be written without touching a file}
        {--profile= : The environment profile — local, ci or predeploy — whose settings the artifacts describe. Overrides SQLENS_PROFILE and the configured profile}';

    /** @var string */
    protected $description = 'Write the active rule set into this project’s coding-agent context files';

    public function handle(
        ActiveRuleResolver $resolver,
        MarkerBlockWriter $markers,
        Filesystem $files,
        Translator $translator,
        Application $app,
        Redactor $redactor,
        Repository $config,
    ): int {
        // First, before the reporter, before the profile, before anything opens a connection. A
        // misconfiguration that surfaces after twenty seconds of catalog reading is one people
        // check for less often — and a key this package does not know is one it IGNORES, silently.
        if ($this->refusesInvalidConfig()) {
            return ExitCode::Misconfiguration->value;
        }

        // The artifacts describe what a run applies, and a run applies its profile's settings: a
        // `ci` that raises the level has to raise it here too, or the guidance names fewer rules
        // than the pipeline enforces. The resolver reads the settings once they are applied.
        $profile = $this->resolveProfile($config);

        if ($profile->profile === null) {
            $this->stderr()->writeln($this->profileRejectionMessage($profile));

            return ExitCode::Misconfiguration->value;
        }

        $targets = $this->targets();

        if ($targets === null) {
            $this->stderr()->writeln($this->sentence($translator, 'agent_rules_unknown_target', [
                'target' => (string) $this->option('target'),
                'known' => 'claude, cursor, copilot, all',
            ]));

            return ExitCode::Misconfiguration->value;
        }

        $override = $this->overridePath();

        if ($override !== null && ProjectPath::isAbsolute($override)) {
            // The artifacts are the project's, so a path is joined to the project root. An absolute one
            // was joined the same way after its leading slash was dropped: the run wrote under the
            // project and reported the path it was given, where nothing was.
            $this->stderr()->writeln($this->sentence($translator, 'agent_rules_output_absolute', ['path' => $override]));

            return ExitCode::Misconfiguration->value;
        }

        if ($override !== null && count($targets) > 1) {
            // One path cannot hold three artifacts, and picking one silently would write two of
            // them nowhere. Named, because the person who typed it meant something specific.
            $this->stderr()->writeln($this->sentence($translator, 'agent_rules_output_needs_one_target'));

            return ExitCode::Misconfiguration->value;
        }

        try {
            $snapshot = $resolver->resolve(connection: $this->connection());
            $artifacts = $this->exporterFor($targets, $redactor, $override)->export($snapshot, ArtifactFamily::AgentRules);
        } catch (UnresolvableRuleCatalog|UnregisterableRenderer $refusal) {
            // Translated when the refusal carries a key, and the English message otherwise. Not a
            // fallback that hides a gap: a refusal without a key has not been localized yet, and
            // printing its English sentence is better than printing an unresolved key at somebody.
            $this->stderr()->writeln(
                $refusal instanceof UnresolvableRuleCatalog && $refusal->translationKey !== null
                    ? $this->sentence($translator, $refusal->translationKey, $refusal->replacements ?? [])
                    : $refusal->getMessage(),
            );

            return ExitCode::Misconfiguration->value;
        }

        $note = $snapshot->context->versionNote();

        if ($note !== null) {
            // Named rather than silent, and on stderr so a piped `--dry-run` stays the artifact.
            $this->stderr()->writeln($note);
        }

        return $this->deliver($artifacts, $snapshot, $override, $markers, $files, $translator, $app->basePath());
    }

    /**
     * Write, check or print — the one branch, at the end, over identical content.
     *
     * @param  list<GeneratedArtifact>  $artifacts
     */
    private function deliver(
        array $artifacts,
        RuleCatalogSnapshot $snapshot,
        ?string $override,
        MarkerBlockWriter $markers,
        Filesystem $files,
        Translator $translator,
        string $root,
    ): int {
        $check = $this->option('check') === true;
        $dryRun = $this->option('dry-run') === true;
        $deviations = 0;

        // Every target is checked before the first one is read, printed or written: a symlink at a
        // target, or at a directory above it, would otherwise send this command to a file outside
        // the project, and a run that refused halfway would leave the other files written.
        $escaping = array_values(array_filter(
            array_map(static fn (GeneratedArtifact $artifact): string => $override ?? $artifact->path, $artifacts),
            static fn (string $relative): bool => ! ArtifactWriting::staysInside($root, $root.'/'.ltrim($relative, '/')),
        ));

        foreach ($escaping as $relative) {
            $this->stderr()->writeln(OutputFormatter::escape($this->sentence($translator, 'agent_rules_outside_project', ['path' => $relative])));
        }

        if ($escaping !== []) {
            return ExitCode::Misconfiguration->value;
        }

        foreach ($artifacts as $artifact) {
            $relative = $override ?? $artifact->path;
            $absolute = $root.'/'.ltrim($relative, '/');
            $existing = $files->exists($absolute) ? (string) $files->get($absolute) : null;
            $desired = $this->desiredContent($artifact, $snapshot, $existing, $markers, $relative);

            if ($dryRun) {
                $this->output->writeln($desired, OutputInterface::OUTPUT_RAW);

                continue;
            }

            if ($check) {
                if ($desired !== $existing) {
                    $deviations++;
                    $this->stderr()->writeln($this->sentence($translator, $existing === null
                        ? 'agent_rules_check_missing'
                        : 'agent_rules_check_stale', ['path' => $relative]));
                }

                continue;
            }

            if (! ArtifactWriting::write($files, $absolute, $desired)) {
                $this->stderr()->writeln($this->sentence($translator, 'agent_rules_unwritable', ['path' => $relative]));

                return ExitCode::Misconfiguration->value;
            }

            $this->line(OutputFormatter::escape($this->sentence($translator, 'agent_rules_written', ['path' => $relative])));
        }

        if ($check) {
            // Distinguishable from a misconfiguration on purpose: a stale artifact is a real
            // finding about the project, not a broken invocation, and a CI job wants to tell them
            // apart without reading the message.
            return $deviations === 0
                ? $this->reportCurrent($translator, count($artifacts))
                : ExitCode::FindingsAboveGate->value;
        }

        return ExitCode::Clean->value;
    }

    /**
     * The complete bytes a target's file should hold.
     *
     * A whole-file target is its content. A marked-region target is that content placed into
     * whatever is already there — which is where the neighbor's own text survives, and why the
     * missing-file case still produces a full answer to compare against rather than a special case.
     */
    private function desiredContent(
        GeneratedArtifact $artifact,
        RuleCatalogSnapshot $snapshot,
        ?string $existing,
        MarkerBlockWriter $markers,
        string $relative,
    ): string {
        if (! $artifact->isMarkedRegion()) {
            return $artifact->content;
        }

        $content = $markers->apply(
            $existing,
            MarkerBlock::agentRules(self::GENERATOR_VERSION, $snapshot->hash()),
            $artifact->content,
        );

        // In the agent's rules directory the section is a rule of its own, and it needs the scope the other formats
        // carry as their glob, or it is loaded into every session.
        return ClaudeRulesFile::covers($relative) ? ClaudeRulesFile::withHeader($existing, $content) : $content;
    }

    /** The clean `--check` result, said out loud rather than left as an empty success. */
    private function reportCurrent(Translator $translator, int $count): int
    {
        $this->line(OutputFormatter::escape($this->sentence($translator, 'agent_rules_check_current', ['count' => $count])));

        return ExitCode::Clean->value;
    }

    /**
     * The renderers for the selected targets, registered on a fresh exporter.
     *
     * Registered here rather than in the service provider because the SELECTION is this command's
     * business: a provider-wide registry would make `--target` a filter over things already built,
     * and a filter is exactly the kind of thing that stops filtering.
     *
     * The `--output` path goes to the renderers as well, because the check their text names has to find the file where
     * this run writes it.
     *
     * @param  list<AgentContextFormat>  $targets
     */
    private function exporterFor(array $targets, Redactor $redactor, ?string $output): MetadataExporter
    {
        $exporter = new MetadataExporter($redactor);

        foreach ($targets as $target) {
            $exporter->register($this->rendererFor($target, $output));
        }

        return $exporter;
    }

    private function rendererFor(AgentContextFormat $target, ?string $output): MetadataRenderer
    {
        return match ($target) {
            AgentContextFormat::Claude => new ClaudeMarkdownRenderer(self::GENERATOR_VERSION, $output),
            AgentContextFormat::Cursor => new CursorRulesRenderer(self::GENERATOR_VERSION, output: $output),
            AgentContextFormat::Copilot => new CopilotInstructionsRenderer(self::GENERATOR_VERSION, output: $output),
        };
    }

    /**
     * The selected targets, or null when the option names something this build does not know.
     *
     * Null rather than a default. A typo answered with "all" would write three files somebody did
     * not ask for, and a typo answered with "none" would report a clean run over nothing.
     *
     * @return list<AgentContextFormat>|null
     */
    private function targets(): ?array
    {
        $target = $this->option('target');

        if (! is_string($target) || $target === '') {
            return null;
        }

        if ($target === 'all') {
            return AgentContextFormat::cases();
        }

        // `tryFrom` rather than a case-insensitive lookup: the option values are documented in the
        // signature, and a resolver that accepted `Claude` would make the accepted set unknowable —
        // the same reasoning the rule-id validator applies to suppressions.
        $format = AgentContextFormat::tryFrom($target);

        return $format instanceof AgentContextFormat ? [$format] : null;
    }

    /**
     * The `--connection` override, or null when the configured one is used.
     *
     * Present because the command's own default is `database.default`, and a project whose dev
     * default is an engine this package has no rules for would otherwise be unable to run it at
     * all — measured on a SQLite-defaulted app, where the run refused with a driver message that
     * was correct and useless.
     */
    private function connection(): ?string
    {
        $connection = $this->option('connection');

        return is_string($connection) && $connection !== '' ? $connection : null;
    }

    /** The `--output` override, or null when the target's own path is used. */
    private function overridePath(): ?string
    {
        $output = $this->option('output');

        return is_string($output) && $output !== '' ? $output : null;
    }

    /** @param  array<string, int|string>  $replace */
    private function sentence(Translator $translator, string $key, array $replace = []): string
    {
        $line = $translator->get('sqlens::messages.commands.'.$key, $replace, ShippedLocale::CODE);

        return is_string($line) ? $line : $key;
    }

    /** The error stream — diagnostics go here, never onto STDOUT. */
    private function stderr(): OutputInterface
    {
        return $this->output->getErrorStyle();
    }
}
