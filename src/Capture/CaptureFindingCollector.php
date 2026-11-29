<?php

declare(strict_types=1);

namespace Pushery\SQLens\Capture;

use LogicException;
use Pushery\SQLens\Agent\Remediation\RemediationValidator;
use Pushery\SQLens\Canonical\Fingerprint;
use Pushery\SQLens\Capture\PreScan\PreScanGate;
use Pushery\SQLens\Capture\PreScan\PreScanHit;
use Pushery\SQLens\Capture\Rules\CaptureRule;
use Pushery\SQLens\Contracts\DerivesDowntimeClass;
use Pushery\SQLens\Contracts\PreScanDetector;
use Pushery\SQLens\Contracts\ProvidesRemediation;
use Pushery\SQLens\Contracts\Rule;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\DowntimeUndetermined;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Findings\Location;
use Pushery\SQLens\Findings\RemediationPayload;
use Pushery\SQLens\Findings\UndeterminedReason;
use Pushery\SQLens\Subjects\CaptureMode;
use Pushery\SQLens\Subjects\MigrationSql;
use Pushery\SQLens\Subjects\SubjectContext;

/**
 * Turns a finished capture run into the findings a lint run reports — the one bridge
 * from the capture model into the finding model, so "which findings did this run
 * produce" has a single answer.
 *
 * Three sources feed it, and every migration passes through all three:
 *
 *   - the level-0 capture-outcome rules (empty capture, a pretend/shadow failure, or
 *     an undetermined capture without a pre-scan hit), each judging the RESULT;
 *   - the static pre-scan hits, each turned into its own addressable `CAP.PRESCAN.*`
 *     undetermined finding located to the line it fired on — so a migration flagged
 *     for several independent reasons reports each, not just the first;
 *   - the driver's own SQL rules, run over the canonicalized statements of a
 *     successful capture. `LintRunner` hands `collect()` the run's active rules, and an empty rule
 *     set is never read as "checked, all clean".
 *
 * "No silent green" is the whole point of running all three: a migration the capture
 * could not conclude — a pre-scan flag, an unparsable file, a rejected statement —
 * always leaves an undetermined finding behind, so it colors the run's three-valued
 * verdict and never vanishes into an empty pass.
 *
 * It reads a capture the layer already produced and evaluates rules that touch no
 * database, so the whole collection is side-effect free (primum non nocere), and it
 * knows no concrete driver — the driver's rules arrive through the contract.
 */
final readonly class CaptureFindingCollector
{
    /** @var list<CaptureRule> */
    private array $captureRules;

    /** @var array<string, CaptureRuleMetadata> */
    private array $preScanMetadata;

    /**
     * The validator every payload passes, built once.
     *
     * Not injectable, and that is the point: an injection seam here would be a way to run the
     * collector without it, and "unbypassable" is the whole property this placement buys.
     */
    private RemediationValidator $remediationValidator;

    /**
     * @param  iterable<CaptureRule>  $captureRules  the level-0 capture-outcome family
     * @param  iterable<PreScanDetector>  $detectors  the pre-scan detectors whose hits this run may carry — their metadata is the source of each CAP.PRESCAN finding's category, level, and documentation page
     */
    public function __construct(iterable $captureRules, iterable $detectors)
    {
        $this->remediationValidator = new RemediationValidator;

        $this->captureRules = is_array($captureRules) ? array_values($captureRules) : iterator_to_array($captureRules, false);

        $metadata = [];

        foreach ($detectors as $detector) {
            $entry = $detector->metadata();
            $metadata[$entry->id] = $entry;
        }

        $this->preScanMetadata = $metadata;
    }

    /**
     * Every finding the run produced, in capture order (the caller's Result::of
     * deduplicates and orders them for reporting).
     *
     * @param  iterable<Rule>  $subjectRules  the resolved driver's SQL rules
     * @return list<Finding>
     */
    public function collect(CaptureRun $run, iterable $subjectRules, SubjectContext $context, string $projectRoot): array
    {
        $subjectRules = is_array($subjectRules) ? array_values($subjectRules) : iterator_to_array($subjectRules, false);

        // The run's own statements, once, so every subject carries the same view of what the
        // whole run does — the material a rule needs when its question is about an absence that
        // one migration cannot settle (see MigrationContext::$runStatements). Built here rather
        // than per result: it is a fact about the run, and computing it per migration would be
        // quadratic over exactly the runs that have most files.
        $runStatements = $run->statementDigestsBySection();

        // Where the next migration of each section begins in that section's run statements, or null
        // once the list stops saying what ran before it — see MigrationContext::$runOffset.
        $runOffsets = [];

        $findings = [];

        foreach ($run->results as $result) {
            // The capture-outcome rules judge the result itself (empty, failed,
            // undetermined-without-a-hit). At most one ever applies to a result.
            foreach ($this->captureRules as $rule) {
                if ($rule->appliesTo($result, $context)) {
                    $findings[] = $rule->evaluate($result, $context, $projectRoot);
                }
            }

            // Each pre-scan hit is its own addressable finding at its own line.
            foreach ($result->preScanHits as $hit) {
                $findings[] = $this->preScanFinding($hit, $result, $context, $projectRoot);
            }

            $section = $result->section->value;
            $runOffset = array_key_exists($section, $runOffsets) ? $runOffsets[$section] : 0;

            // The run carries none of a failed or undetermined result's statements, so no list after
            // it can say what ran before.
            $runOffsets[$section] = $result->isPass() && $runOffset !== null ? $runOffset + count($result->statementDigests()) : null;

            // The driver's SQL rules see only a successful capture's canonicalized
            // statements; a failed or undetermined result has no subject to hand them.
            if ($result->isPass()) {
                // A roundtrip's down legs run in reverse, while the run lists them in file order.
                foreach ($result->toSubjects($context, $runStatements[$section] ?? [], $result->section === CaptureSection::Down ? null : $runOffset) as $statement) {
                    // The statement, then each later action of an `ALTER TABLE` action list that does
                    // something else, as the statement it would be on its own. A finding the
                    // statement already produced is not reported again for one of its actions: a rule
                    // about the whole statement gives every action of it the same answer and the
                    // same fix. A rule about a column does not. `drop a, drop b` loses two columns,
                    // and the fix for each names its own, so the fix is part of what makes a finding
                    // the same one.
                    $reported = [];

                    foreach ([$statement, ...$statement->actionSubjects()] as $subject) {
                        foreach ($subjectRules as $rule) {
                            if (! $rule->appliesTo($subject)) {
                                continue;
                            }

                            $judged = $rule->evaluate($subject);

                            if ($judged === []) {
                                continue;
                            }

                            $remediation = $this->remediationFor($rule, $subject);

                            foreach ($judged as $finding) {
                                // The identity the result dedupes by as well, so what this keeps apart
                                // stays apart in the report and in a baseline written from it.
                                $identity = Finding::identityOf($finding->ruleId, $finding->location, $remediation);

                                if (isset($reported[$identity])) {
                                    continue;
                                }

                                $reported[$identity] = true;

                                // Both marks come from what the rule DECLARED on the
                                // contract, stamped here rather than inside the rule.
                                // For confidence that is what stops a heuristic verdict
                                // reaching a reader wearing the face of a proof because
                                // someone forgot; for the downtime class it is what
                                // makes the declaration mean anything at all — a rule
                                // can name its deploy impact and, without this, the
                                // finding a deploy script reads would never carry it.
                                $marked = $finding->withConfidence($rule->confidence());

                                // The statement's canonical form, which is what a baseline tells
                                // two findings of one rule in one migration apart by.
                                if ($subject->excerpt instanceof Fingerprint) {
                                    $marked = $marked->withExcerpt($subject->excerpt);
                                }

                                $downtime = $this->downtimeClassFor($rule, $subject);

                                if ($downtime instanceof DowntimeClass) {
                                    $marked = $marked->withDowntimeClass($downtime);
                                } elseif ($downtime instanceof DowntimeUndetermined) {
                                    $marked = $marked->withDowntimeUndetermined($downtime);
                                }

                                // The fix material, from the one rule that judged this statement.
                                // Stamped here for the same reason the two marks above are: it is
                                // a capability a few rules have, and asking for it at the single
                                // place findings are assembled is what stops a rule from being
                                // able to forget to attach its own.
                                $findings[] = $this->stamped($marked, $remediation);
                            }
                        }
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * The downtime class to stamp: the rule's constant, or the one it derives for this statement.
     *
     * Most rules answer with a constant and are right to — an index built without CONCURRENTLY
     * blocks, always. A rule keyed on a data table cannot: MySQL's online-DDL matrix answers per
     * operation and per server version, so two statements one rule flags can legitimately differ,
     * and a single constant would have to be wrong about one of them.
     *
     * The derived answer REPLACES the constant rather than supplementing it, so there is exactly
     * one class per finding and never a question of which of two wins. A rule whose data source
     * could not classify the operation answers with the undetermined and its reason, which the
     * finding carries in place of a class; a rule that derives null makes no claim, and the finding
     * carries neither. Neither falls back to the constant: substituting a default would be exactly
     * the silent green this package refuses.
     */
    private function downtimeClassFor(Rule $rule, MigrationSql $subject): DowntimeClass|DowntimeUndetermined|null
    {
        return $rule instanceof DerivesDowntimeClass
            ? $rule->downtimeClassFor($subject->canonicalView())
            : $rule->downtimeClass();
    }

    /**
     * The fix material for this statement, or null for the great majority of rules that have none.
     *
     * The rule is handed the same CANONICAL view {@see DerivesDowntimeClass} receives — the
     * classified statement, never the raw grammar — so a template fills its placeholders from
     * targets and key columns the classifier already resolved rather than by re-reading SQL.
     *
     * ## One rule, one claim about the deploy
     *
     * A payload names a downtime class of its own, and the finding beside it carries the one
     * stamped above. A rule that implements both this and {@see DerivesDowntimeClass} therefore has
     * two places to answer the same question, and must read its payload's class from the same
     * derivation rather than from its constant — otherwise the finding and the material attached to
     * it tell a reader two different things about the same statement. No rule does both today; the
     * obligation is written here because the day one does, this is the line it will be read against.
     */
    private function remediationFor(Rule $rule, MigrationSql $subject): ?RemediationPayload
    {
        return $rule instanceof ProvidesRemediation
            ? $rule->remediationFor($subject->canonicalView())
            : null;
    }

    /**
     * The finding, carrying its material — or carrying why it does not.
     *
     * This is the only place a payload reaches a finding, which is what makes the validator
     * unbypassable rather than merely available: a reporter cannot reach around it, because a
     * reporter never sees a payload that did not come through here.
     *
     * A refusal never touches the finding itself. The rule looked at the statement and was right
     * about it; what failed is the material this package built to go with it, and downgrading a real
     * verdict over our own defect would hide a problem behind a second one.
     */
    private function stamped(Finding $finding, ?RemediationPayload $payload): Finding
    {
        if (! $payload instanceof RemediationPayload) {
            return $finding;
        }

        $refusal = $this->remediationValidator->refusalFor($payload);

        return $refusal === null
            ? $finding->withRemediation($payload)
            : $finding->withRemediationRefusal($refusal);
    }

    /**
     * What becomes of a migration the pre-scan flagged, for the kind of hit and the mode of the run.
     *
     * The sentence used to send every reader to shadow mode, which runs only a migration whose hits
     * are all introspection guards: a reader who followed it for a side effect found the same finding
     * under `--shadow` and nothing to do about it.
     */
    private function preScanResolution(PreScanHit $hit, CaptureResult $result): string
    {
        if (! PreScanGate::shadowResolves($hit->ruleId)) {
            return 'so it was not executed, and shadow mode holds it back as well, because a throwaway '
                .'database cannot contain what it reaches or the data its path depends on';
        }

        return $result->mode === CaptureMode::Shadow
            ? 'and another hit held it back, so this guard was not run either'
            : 'so it was not pretend-executed; shadow mode runs it against a throwaway database, where '
                .'this guard gets a real answer';
    }

    /**
     * One pre-scan hit as an undetermined finding: the detector's own metadata gives
     * it the category, level, stability, and documentation page a report and a
     * baseline address it by; the hit gives it the line and the reason a user reads.
     */
    private function preScanFinding(PreScanHit $hit, CaptureResult $result, SubjectContext $context, string $projectRoot): Finding
    {
        // The hit's rule id always comes from a detector this collector was built
        // with, so its metadata is always present; the throw guards that invariant.
        $metadata = $this->preScanMetadata[$hit->ruleId] ?? throw new LogicException("no pre-scan metadata for rule id {$hit->ruleId}");

        return Finding::undetermined(
            $hit->ruleId,
            $metadata->messagePrefix,
            sprintf('%s (%s). The pre-scan flagged this migration, %s.', $hit->reason, $hit->target, $this->preScanResolution($hit, $result)),
            UndeterminedReason::PreScanFlagged,
            Location::inMigration(
                $result->file,
                $result->migrationClass,
                0,
                $result->section->direction(),
                $projectRoot,
                $hit->line,
            ),
            $metadata->category,
            $metadata->level,
            $metadata->stability,
            $metadata->documentationUrl,
            $context,
            $metadata->severity,
        );
    }
}
