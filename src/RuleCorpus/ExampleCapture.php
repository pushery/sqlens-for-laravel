<?php

declare(strict_types=1);

namespace Pushery\SQLens\RuleCorpus;

use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Capture\CaptureResult;
use Pushery\SQLens\Capture\CaptureSection;
use Pushery\SQLens\Capture\PendingMigration;
use Pushery\SQLens\Contracts\Captor;
use Pushery\SQLens\Format\SafeFileWriter;
use RuntimeException;

/**
 * The SQL an example sends, taken the way `sqlens:lint` takes it from a migration.
 *
 * Each migration of the example is written to a file and handed to the captor a lint run builds:
 * the pre-scan, Laravel's pretend mode on a connection that is never opened, and the
 * canonicalization. What the corpus keeps of each statement is the text it reaches the server
 * with, its bindings written in, because that is what an engine in another language receives from
 * its own migrations.
 *
 * A migration the pre-scan holds back, or one the capture cannot read, is reported with its
 * reason rather than left out, so an example the corpus cannot carry is named in it. A migration
 * whose `up()` sends nothing is left out, as the package's own check of its examples leaves it out:
 * such a part of an example is a comment between two migrations, not a migration.
 *
 * @phpstan-type CorpusMigration array{within_transaction: bool, allows_destructive: bool, up: list<string>, down: list<string>|null}
 */
final readonly class ExampleCapture
{
    /**
     * @param  Captor  $captor  the capture chain of a lint run, built on a connection of its own
     * @param  string  $directory  an existing directory the migration files are written to
     * @param  string  $connection  the name of the connection the captor captures on
     */
    public function __construct(
        private Captor $captor,
        private string $directory,
        private string $connection,
    ) {}

    /**
     * The migrations of one example as captured, or the reason they could not be captured.
     *
     * @param  list<ExampleMigration>  $migrations
     * @param  string  $name  a file-name-safe name for the example, unique within one directory
     * @return list<CorpusMigration>|string
     */
    public function capture(array $migrations, string $name): array|string
    {
        $pending = [];
        $rollbacks = [];

        foreach ($migrations as $index => $migration) {
            $file = sprintf('%s/2026_01_01_%06d_%s.php', $this->directory, $index + 1, $name);

            if (! SafeFileWriter::ensure($file, $this->source($migration))) {
                throw new RuntimeException(sprintf('The example migration could not be written to %s.', $file));
            }

            $pending[$file] = new PendingMigration($file, basename($file, '.php'), orderIndex: $index, connection: $this->connection);

            if ($migration->down !== null) {
                $rollbacks[] = $pending[$file];
            }
        }

        $up = $this->byFile($this->captor->capture(array_values($pending), CaptureSection::Up)->results);
        $down = $this->byFile($this->captor->capture($rollbacks, CaptureSection::Down)->results);

        $captured = [];

        foreach (array_keys($pending) as $index => $file) {
            $rolledBack = $migrations[$index]->down !== null;
            $failure = $this->failure($up[$file] ?? null) ?? ($rolledBack ? $this->failure($down[$file] ?? null) : null);

            if ($failure !== null) {
                return sprintf('migration %d %s', $index + 1, $failure);
            }

            $statements = $this->statements($up[$file] ?? null);

            if ($statements === []) {
                continue;
            }

            $captured[] = [
                'within_transaction' => $migrations[$index]->withinTransaction,
                'allows_destructive' => $migrations[$index]->allowsDestructive,
                'up' => $statements,
                'down' => $rolledBack ? $this->statements($down[$file] ?? null) : null,
            ];
        }

        return $captured;
    }

    /**
     * The migration file for one migration of an example.
     *
     * The example is the body of the method, so the file around it is the anonymous migration
     * class Laravel generates, with the imports an example takes for granted. A rollback is
     * written only where the example shows one.
     */
    private function source(ExampleMigration $migration): string
    {
        return implode("\n", [
            '<?php',
            '',
            'use Illuminate\Database\Migrations\Migration;',
            'use Illuminate\Database\Schema\Blueprint;',
            'use Illuminate\Support\Facades\DB;',
            'use Illuminate\Support\Facades\Schema;',
            '',
            'return new class extends Migration',
            '{',
            $migration->withinTransaction ? '' : '    public $withinTransaction = false;',
            '',
            '    public function up(): void',
            '    {',
            $migration->up,
            '    }',
            '',
            $migration->down === null ? '' : "    public function down(): void\n    {\n".$migration->down."\n    }",
            '};',
            '',
        ]);
    }

    /**
     * @param  array<array-key, CaptureResult>  $results
     * @return array<string, CaptureResult>
     */
    private function byFile(array $results): array
    {
        $byFile = [];

        foreach ($results as $result) {
            $byFile[$result->file] = $result;
        }

        return $byFile;
    }

    /** Why a migration's capture cannot go into the corpus, or null when it can. */
    private function failure(?CaptureResult $result): ?string
    {
        return match (true) {
            ! $result instanceof CaptureResult => 'has no capture result',
            $result->isPass() => null,
            default => sprintf('could not be captured (%s)', $result->failureDetail ?? $result->reason->value ?? $result->outcome->value),
        };
    }

    /**
     * The statements of a capture, as the text each one reaches the server with.
     *
     * @return list<string>
     */
    private function statements(?CaptureResult $result): array
    {
        return array_map(
            static fn (CapturedStatement $statement): string => $statement->substitutedSql ?? $statement->rawSql,
            $result->statements ?? [],
        );
    }
}
