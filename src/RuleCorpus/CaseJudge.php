<?php

declare(strict_types=1);

namespace Pushery\SQLens\RuleCorpus;

use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Capture\CaptureFindingCollector;
use Pushery\SQLens\Capture\CaptureResult;
use Pushery\SQLens\Capture\CaptureRun;
use Pushery\SQLens\Capture\CaptureSection;
use Pushery\SQLens\Contracts\AcceptsRunClock;
use Pushery\SQLens\Contracts\Captor;
use Pushery\SQLens\Contracts\Rule;
use Pushery\SQLens\Drivers\Capture\DriverCaptorFactory;
use Pushery\SQLens\Drivers\DriverRegistry;
use Pushery\SQLens\Engine\ResolvedServerVersion;
use Pushery\SQLens\Reporting\Suppression\DestructiveOptInSuppressionSource;
use Pushery\SQLens\Rules\ServerVersion;
use Pushery\SQLens\Security\PathBinding;
use Pushery\SQLens\Subjects\CaptureMode;
use Pushery\SQLens\Subjects\DownMethodState;
use Pushery\SQLens\Subjects\MigrationDirection;
use Pushery\SQLens\Subjects\SubjectContext;
use Pushery\SQLens\Today;
use RuntimeException;

/**
 * The findings a set of migrations draws, judged from their statements alone.
 *
 * This is the reading an engine in another language can reproduce. It sees the SQL each migration
 * sends, whether the migration runs in a transaction, whether it declares the destructive opt-in,
 * and what its rollback sends, and nothing a parse of the PHP source would add. The statements pass
 * through the canonicalization a capture applies, a rollback rides on its migration the way the
 * pre-scan attaches it, and the opt-in waives the rules it waives in a lint run. Every migration
 * counts as one from the project's own migration path, so a rule that asks where a statement came
 * from gets the answer a lint run gives it for such a file.
 *
 * @phpstan-import-type CorpusMigration from ExampleCapture
 */
final readonly class CaseJudge
{
    /** The project root the findings are placed under. The migrations exist nowhere on disk. */
    private const string ROOT = '/corpus';

    /** The migration path of that project, which every migration of a case lies in. */
    private const string MIGRATIONS = 'database/migrations';

    /**
     * @param  list<Rule>  $rules
     */
    private function __construct(
        private DriverCaptorFactory $factory,
        private array $rules,
        private SubjectContext $context,
    ) {}

    /**
     * The judge for one engine: the rules its driver ships whose ids are named, on the given server
     * version and profile, judging on the given day.
     *
     * The driver comes with its defaults rather than from the application's configuration, so the
     * findings depend on the statements and on nothing the host configured.
     *
     * @param  list<string>  $ruleIds
     */
    public static function of(DriverCaptorFactory $factory, string $driver, string $serverVersion, string $profile, string $today, array $ruleIds): self
    {
        $resolved = new DriverRegistry()->resolve($driver) ?? throw new RuntimeException(sprintf('No driver is registered under the key %s.', $driver));
        $resolved = $resolved instanceof AcceptsRunClock ? $resolved->withRunClock(Today::of($today)) : $resolved;
        $version = ServerVersion::parse($serverVersion, $driver);

        $rules = [];

        foreach ($resolved->rules() as $rule) {
            if (in_array($rule->id(), $ruleIds, true)) {
                $rules[] = $rule;
            }
        }

        return new self($factory, $rules, new SubjectContext(
            driver: $driver,
            profile: $profile,
            strictTools: false,
            resolvedServerVersion: ResolvedServerVersion::detected($version instanceof ServerVersion ? $version : throw new RuntimeException(sprintf('The server version %s does not parse for %s.', $serverVersion, $driver))),
            pathBinding: PathBinding::asWritten([self::MIGRATIONS], self::ROOT),
        ));
    }

    /**
     * The rules that fail or cannot decide on these migrations, each with its outcome once, in the
     * order of their ids.
     *
     * @param  list<CorpusMigration>  $migrations
     * @return list<array{rule: string, outcome: string}>
     */
    public function judge(array $migrations): array
    {
        $up = [];
        $down = [];
        $states = [];
        $optedIn = [];

        foreach ($migrations as $index => $migration) {
            $name = sprintf('2026_01_01_%06d_example', $index + 1);
            $file = self::MIGRATIONS.'/'.$name.'.php';
            $rollback = $migration['down'];

            $up[] = CaptureResult::captured($file, $name, $this->statements($migration['up'], MigrationDirection::Up, $migration['within_transaction']), CaptureSection::Up, CaptureMode::Pretend);

            // A migration without a rollback has no `down()` method, and one whose rollback sends
            // nothing has an empty one: the two states the pre-scan reads off the source.
            $states[$file] = match ($rollback) {
                null => DownMethodState::Missing,
                [] => DownMethodState::Empty,
                default => DownMethodState::Present,
            };

            if ($rollback !== null && $rollback !== []) {
                $down[] = CaptureResult::captured($file, $name, $this->statements($rollback, MigrationDirection::Down, $migration['within_transaction']), CaptureSection::Down, CaptureMode::Pretend);
            }

            if ($migration['allows_destructive']) {
                $optedIn[$file] = true;
            }
        }

        $captor = $this->factory->canonicalizing(new RecordedCaptor($up, $down), $this->context);
        $captor = $captor instanceof Captor ? $captor : throw new RuntimeException(sprintf('The %s driver has no capture wiring to judge statements with.', $this->context->driver));

        $legs = [];

        foreach ($captor->capture([], CaptureSection::Down)->results as $result) {
            $legs[$result->file] = $result->asDownLeg();
        }

        $results = array_map(
            static fn (CaptureResult $result): CaptureResult => (isset($legs[$result->file]) ? $result->withDownLeg($legs[$result->file]) : $result)
                ->withDownMethodState($states[$result->file] ?? DownMethodState::Missing),
            $captor->capture([], CaptureSection::Up)->results,
        );

        $findings = [];

        // A rule reports a finding only where it fails or cannot decide, so every finding counts.
        foreach (new CaptureFindingCollector([], [])->collect(CaptureRun::of($results, CaptureMode::Pretend), $this->rules, $this->context, self::ROOT) as $finding) {
            if (isset($optedIn[(string) $finding->location->file]) && in_array($finding->ruleId, DestructiveOptInSuppressionSource::FAMILY, true)) {
                continue;
            }

            $outcome = $finding->status->outcome->value;
            $findings[$finding->ruleId.' '.$outcome] = ['rule' => $finding->ruleId, 'outcome' => $outcome];
        }

        ksort($findings, SORT_STRING);

        return array_values($findings);
    }

    /**
     * @param  list<string>  $sql
     * @return list<CapturedStatement>
     */
    private function statements(array $sql, MigrationDirection $direction, bool $withinTransaction): array
    {
        $statements = [];

        foreach ($sql as $sequence => $text) {
            $statements[] = new CapturedStatement($text, [], $sequence, $direction, $withinTransaction, $this->context->driver, $this->context->driver);
        }

        return $statements;
    }
}
