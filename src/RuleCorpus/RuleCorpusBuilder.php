<?php

declare(strict_types=1);

namespace Pushery\SQLens\RuleCorpus;

use Closure;
use Pushery\SQLens\Rules\RuleExampleEntry;
use Pushery\SQLens\Rules\RuleExamples;

/**
 * The body of the rule corpus, built from the rule register, the rule examples and the rules each
 * engine's driver ships.
 *
 * Every rule of the suite gets a row, so an engine can tell what the suite holds and which part of
 * it applies to it. Every rule of the corpus's engine gets its examples as cases: the bad one and
 * the good one, each as the migrations it describes, with the statements they send and the
 * findings they draw. Where such a rule lacks a bad case that draws it or a good case that does
 * not, the exceptions name the rule with the reason, so a gap is stated in the corpus rather than
 * left for an engine to find.
 *
 * @phpstan-import-type CorpusMigration from ExampleCapture
 */
final readonly class RuleCorpusBuilder
{
    /**
     * @param  Closure(list<ExampleMigration>, string): (list<CorpusMigration>|string)  $capture  the migrations of an example as captured, or why they could not be
     * @param  Closure(list<CorpusMigration>): list<array{rule: string, outcome: string}>  $judge  the findings a case draws
     */
    public function __construct(
        private Closure $capture,
        private Closure $judge,
    ) {}

    /**
     * @param  array<string, array<array-key, mixed>>  $registry  the rule register, keyed by rule id
     * @param  array<string, list<string>>  $driverRules  the ids of the rules each engine's driver ships, keyed by engine
     * @param  list<string>  $destructiveRules  the rules a migration's destructive opt-in waives
     * @return array{destructive_rules: list<string>, rules: list<array<string, mixed>>, cases: list<array<string, mixed>>, exceptions: list<array{rule: string, reasons: list<string>}>}
     */
    public function build(array $registry, RuleExamples $examples, array $driverRules, string $suite, string $driver, array $destructiveRules): array
    {
        $rules = [];
        $cases = [];
        $exceptions = [];

        ksort($registry, SORT_STRING);
        sort($destructiveRules, SORT_STRING);

        foreach ($registry as $id => $row) {
            $suites = $row['suites'] ?? [];

            if (! is_array($suites) || ! in_array($suite, $suites, true)) {
                continue;
            }

            $rules[] = [
                'id' => $id,
                'source' => $row['source'] ?? null,
                'drivers' => array_keys(array_filter($driverRules, static fn (array $ids): bool => in_array($id, $ids, true))),
                'level' => $row['level'] ?? null,
                'category' => $row['category'] ?? null,
                'severity' => $row['severity'] ?? null,
                'confidence' => $row['confidence'] ?? null,
                'stability' => $row['stability'] ?? null,
                'title' => $row['title'] ?? null,
                'summary' => $row['summary'] ?? null,
                'documentation_url' => $row['documentation_url'] ?? null,
            ];

            if (! in_array($id, $driverRules[$driver] ?? [], true)) {
                continue;
            }

            $entry = $examples->entries[$id] ?? null;
            $reasons = [];

            if (! $entry instanceof RuleExampleEntry) {
                $exceptions[] = ['rule' => $id, 'reasons' => ['the rule has no example']];

                continue;
            }

            foreach (['bad' => $entry->bad, 'good' => $entry->good] as $kind => $example) {
                $migrations = $entry->language === RuleExampleEntry::LANGUAGE_PHP
                    ? ($this->capture)(ExampleMigration::listOf($example), strtolower((string) preg_replace('/[^A-Za-z0-9]+/', '_', $id)).'_'.$kind)
                    : sprintf('is written as %s rather than as a migration', $entry->language);

                if (is_string($migrations) || $migrations === []) {
                    $reasons[] = sprintf('the %s example %s', $kind, is_string($migrations) ? $migrations : 'sends no statement');

                    continue;
                }

                $findings = ($this->judge)($migrations);
                $cases[] = ['rule' => $id, 'example' => $kind, 'migrations' => $migrations, 'findings' => $findings];
                $reason = $this->shortfall($kind, array_column(array_filter($findings, static fn (array $finding): bool => $finding['rule'] === $id), 'outcome'));

                if ($reason !== null) {
                    $reasons[] = $reason;
                }
            }

            if ($reasons !== []) {
                $exceptions[] = ['rule' => $id, 'reasons' => $reasons];
            }
        }

        return [
            'destructive_rules' => $destructiveRules,
            'rules' => $rules,
            'cases' => $cases,
            'exceptions' => $exceptions,
        ];
    }

    /**
     * Why a case does not show what its kind of example is for, or null when it does: a bad
     * example fails its rule, and a good one leaves its rule without a finding.
     *
     * @param  list<string>  $outcomes  the outcomes the case draws for its own rule
     */
    private function shortfall(string $kind, array $outcomes): ?string
    {
        return match (true) {
            $kind === 'bad' && in_array('fail', $outcomes, true) => null,
            $kind === 'bad' && $outcomes !== [] => 'the bad example leaves the rule undetermined from its statements alone',
            $kind === 'bad' => 'the bad example does not draw the rule from its statements alone',
            $outcomes === [] => null,
            in_array('fail', $outcomes, true) => 'the good example draws the rule',
            default => 'the good example leaves the rule undetermined',
        };
    }
}
