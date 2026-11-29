<?php

declare(strict_types=1);

namespace Pushery\SQLens\Tools\Squawk;

use Pushery\SQLens\Capture\CaptureResult;
use Pushery\SQLens\Capture\CaptureRun;
use Pushery\SQLens\Engine\ResolvedServerVersion;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Subjects\SubjectContext;
use Pushery\SQLens\Tools\ToolDiagnostic;
use Pushery\SQLens\Tools\ToolFindingGate;
use Pushery\SQLens\Tools\ToolPayload;
use Pushery\SQLens\Tools\ToolPositionMapper;

/**
 * What Squawk adds to one lint run — the single place the whole adapter chain is assembled.
 *
 * One seam rather than six calls scattered through the runner, because the order is load-bearing
 * and the guarantees only hold end to end: the run's own findings must come out unchanged, the
 * tool's must be placed before they are mapped, and de-duplication has to happen before
 * suppression or a baseline gets pinned to findings that were about to be merged.
 *
 * It is invoked per MIGRATION, not per run. One invocation carries one reported path and one
 * transaction assumption, and a run that handed the tool everything at once would have to pick
 * one of each for migrations that disagree.
 *
 * Until it times out. The bound limits one invocation, and every later call would wait it out
 * again, so a run over many pending migrations would wait their number times the bound. After
 * the first timeout the remaining migrations are not sent, each reported as such, with the
 * migration the tool timed out on named.
 *
 * Nothing here can end the run. Every failure of the tool becomes a named undetermined finding,
 * because an amplifier that was asked a question must never be able to stop the run that asked.
 */
final readonly class SquawkContribution
{
    /**
     * The bound one invocation gets when the project sets none.
     *
     * It mirrors the shipped config value rather than duplicating a policy: the two are checked
     * against each other, so a default that drifted out of the config file cannot go unnoticed.
     */
    public const float DEFAULT_TIMEOUT_SECONDS = 10.0;

    public function __construct(
        private SquawkRunner $runner,
        private SquawkFindingMapper $mapper,
        private SquawkDeduplicator $deduplicator,
        private ToolPositionMapper $positions,
        private float $timeoutSeconds,
        /**
         * Whether the tool may run in the single-file fast path.
         *
         * Off in the shipped config. The fast path promises sub-second turnaround so a pre-commit
         * hook or an editor-save loop stays usable, and a subprocess is exactly the cost that
         * promise cannot absorb by accident. Turning it on is a trade somebody makes on purpose.
         */
        private bool $onFastPath,
        /**
         * The own timeout rules the project keeps quiet. A tool finding that demands what one of them
         * would is left out with it. Null keeps every finding.
         */
        private ?SquawkTimeoutDemands $timeouts = null,
    ) {}

    /**
     * The run's findings, some of them confirmed, plus whatever only the tool found.
     *
     * @param  list<Finding>  $own
     * @return list<Finding>
     */
    public function contribute(
        array $own,
        CaptureRun $run,
        ToolDiagnostic $diagnostic,
        ResolvedServerVersion $version,
        SubjectContext $context,
        ToolFindingGate $gate,
        bool $fastPath = false,
    ): array {
        // Nothing to run against, and nothing to say about it: the run already reports an
        // unavailable tool as its own named finding, from the diagnostic. Repeating it here would
        // be the same absence twice.
        if (! $diagnostic->isAvailable() || $diagnostic->path === null) {
            return $own;
        }

        if ($fastPath && ! $this->onFastPath) {
            // Named, not silent. The project wants these checks — it capped where they may cost a
            // second — so a run that left them out would be a smaller check with the same
            // face as a full one.
            return [...$own, ...array_map(
                fn (CaptureResult $result): Finding => $this->degraded(SquawkFailureReason::SkippedOnFastPath, $result, $context),
                $run->results,
            )];
        }

        $tool = [];
        $timedOutOn = null;

        foreach ($run->results as $result) {
            if ($timedOutOn !== null) {
                $tool[] = $this->degraded(SquawkFailureReason::RunFailed, $result, $context, sprintf('not sent to squawk, which timed out on %s earlier in this run', $timedOutOn));

                continue;
            }

            [$findings, $timedOut] = $this->forMigration($result, $diagnostic, $version, $context);
            $timedOutOn = $timedOut ? $result->migrationClass : null;

            foreach ($findings as $finding) {
                $tool[] = $finding;
            }
        }

        if ($this->timeouts instanceof SquawkTimeoutDemands) {
            $tool = $this->timeouts->keep($tool);
        }

        $merged = $this->deduplicator->merge($own, $gate->apply($tool));

        return $merged->all();
    }

    /**
     * The `SQUAWK.*` ids a run behind this gate does not ask: those above its level or outside its
     * categories, and every one on a fast path the tool does not run on.
     *
     * A baseline entry under one of them cannot be matched in such a run, so the run cannot call it
     * stale. The conditions are the ones {@see self::contribute()} applies.
     *
     * @return list<string>
     */
    public function unaskedIds(ToolFindingGate $gate, bool $fastPath = false): array
    {
        return $fastPath && ! $this->onFastPath
            ? $this->mapper->reportedIds()
            : $this->mapper->reportedIds(unaskedBy: $gate);
    }

    /**
     * What the tool contributed for one migration, and whether it timed out doing so.
     *
     * @return array{0: list<Finding>, 1: bool}
     */
    private function forMigration(
        CaptureResult $result,
        ToolDiagnostic $diagnostic,
        ResolvedServerVersion $version,
        SubjectContext $context,
    ): array {
        $statements = SquawkStatements::of($result);

        if ($statements === []) {
            return [[], false];
        }

        $payload = ToolPayload::of($statements);
        $assumedVersion = SquawkServerVersionAssumption::forRun($version);
        $transaction = SquawkTransactionAssumption::forMigration($statements);

        // An assumption SQLens could not establish is reported, not replaced by the tool's own
        // default. Running anyway would produce a verdict about a different server, or a different
        // transaction model, inside a report that says nothing about the substitution.
        foreach ([$assumedVersion, $transaction] as $assumption) {
            if ($assumption instanceof SquawkFailureReason) {
                return [[$this->degraded($assumption, $result, $context)], false];
            }
        }

        $outcome = $this->runner->run(
            $diagnostic->path ?? '',
            $payload,
            new SquawkInvocation(
                reportedPath: $result->file,
                pgVersion: is_string($assumedVersion) ? $assumedVersion : null,
                insideTransaction: is_bool($transaction) ? $transaction : null,
                timeoutSeconds: $this->timeoutSeconds,
            ),
        );

        if (! $outcome->produced()) {
            return [[$this->degraded($outcome->failure ?? SquawkFailureReason::RunFailed, $result, $context, $outcome->detail)], $outcome->timedOut];
        }

        $findings = [];

        foreach ($outcome->findings as $raw) {
            $finding = $this->mapper->map($raw, $this->positions->atZeroBasedLine($payload, $raw->zeroBasedLine), $context);

            if ($finding instanceof Finding) {
                $findings[] = $finding;
            }
        }

        return [$findings, false];
    }

    /**
     * A degradation of the TOOL's contribution — never of the run.
     *
     * It names the migration it is about, because a run over forty migrations that said only
     * "squawk failed" would leave a reader with nowhere to look.
     */
    private function degraded(SquawkFailureReason $reason, CaptureResult $result, SubjectContext $context, string $detail = ''): Finding
    {
        return $this->mapper->degradation($reason, $result, $context, $detail);
    }
}
