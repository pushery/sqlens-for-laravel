<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Rules\L4;

use Override;
use Pushery\SQLens\Canonical\CanonicalName;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementTarget;
use Pushery\SQLens\Contracts\ProvidesRemediation;
use Pushery\SQLens\Drivers\Mysql\Rules\AbstractMysqlRule;
use Pushery\SQLens\Drivers\Mysql\Rules\Support\ColumnNullabilityBefore;
use Pushery\SQLens\Findings\Confidence;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\RemediationPayload;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Remediation\NoSafeSequenceTemplate;
use Pushery\SQLens\Rules\StabilityTier;
use Pushery\SQLens\Subjects\MigrationStatementView;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * A column that refuses NULL and has no default breaks every `INSERT` of a still-running old
 * application version that leaves the column out: the old code does not know the column or relies on
 * its default, writes no value, and MySQL answers `1364` under strict mode, which Laravel's MySQL
 * connection sets.
 *
 * The deploy window is a property of what still runs in front of the database, not of the engine, so
 * this rule asks what its PostgreSQL sibling asks. Only the statements differ. Three reach that state,
 * each on a table the same migration did not create:
 *
 * - `ADD COLUMN … NOT NULL` with no default, generated value or `AUTO_INCREMENT`.
 * - `MODIFY` to `NOT NULL` with no default, on a column the run knows took NULL until then.
 * - `MODIFY` without a default, or `ALTER COLUMN … DROP DEFAULT`, on a column the run knows had one
 *   and that refuses NULL after the statement.
 *
 * The last two are read against what the column was before ({@see ColumnNullabilityBefore}), and that
 * is the whole design: Laravel's `->change()` writes the column whole, and MySQL keeps no attribute the
 * new definition leaves out, so widening a `varchar` writes `NOT NULL` whether or not it changes
 * anything. Where the run does not say what the column was, a `--file` run or a gap, the rule stays
 * silent rather than report every restatement. What it does report of `->change()` is real: a column
 * that kept a default loses it whenever `->default()` is left off. A `CHANGE`, which renames the column
 * as well, is the rename rule's case and stays silent here.
 *
 * It is `heuristic` for the reason {@see DropWithoutDeployWindowRule} is: SQLens sees the SQL, not
 * whether the code that leaves the column out is already gone.
 */
final class NotNullWithoutDefaultRule extends AbstractMysqlRule implements ProvidesRemediation
{
    private const string LIMIT = 'SQLens reads only the SQL, not your application code, so treat this as a prompt to '
        .'confirm the window, not a proof that it is missing.';

    /** `ALTER [COLUMN] <name> DROP DEFAULT`, which leaves the rest of the definition as it is. */
    private const string DROP_DEFAULT = '/\bALTER\s+(?:COLUMN\s+)?('.CanonicalName::PATTERN.')\s+DROP\s+DEFAULT\b/i';

    /** The considered `none`, built once. */
    private readonly NoSafeSequenceTemplate $noSafeSequence;

    public function __construct(string $projectRoot)
    {
        parent::__construct($projectRoot);
        $this->noSafeSequence = new NoSafeSequenceTemplate;
    }

    /**
     * A considered `none`. The value the rows get is a decision about the data: a default fits where
     * one value is right for every row, the ones already there and the ones the previous release
     * inserts, and otherwise the column arrives nullable and refuses NULL only in a later deploy. The
     * note names both, and choosing between them is the application's.
     *
     * Null for a statement this rule does not report, so a fix never travels without its finding.
     */
    public function remediationFor(MigrationStatementView $statement): ?RemediationPayload
    {
        if ($this->judge($statement) === null) {
            return null;
        }

        return $this->noSafeSequence->payload(
            'sqlens::messages.remediation.no_safe_sequence.not_null_without_default',
            'sqlens::messages.remediation.no_safe_sequence.not_null_verification',
            $this->id(),
            $this->downtimeClass(),
        );
    }

    public function id(): string
    {
        return 'MY.L4.NOT_NULL_WITHOUT_DEFAULT';
    }

    public function level(): Level
    {
        return Level::BackwardCompatibility;
    }

    /** Online: the break is in the writes of the release before, not in a lock. */
    #[Override]
    public function downtimeClass(): DowntimeClass
    {
        return DowntimeClass::Online;
    }

    /** Heuristic: the tool sees the SQL, not whether the old application version still leaves the column out. */
    #[Override]
    public function confidence(): Confidence
    {
        return Confidence::Heuristic;
    }

    /** Preview, as every new check starts: it runs where a project asks for it. */
    #[Override]
    public function stability(): StabilityTier
    {
        return StabilityTier::Preview;
    }

    protected function judge(MigrationStatementView $statement): ?string
    {
        $table = $statement->soleTarget(SchemaObjectType::Table);

        // A table created in this same migration never existed for a prior deploy, so no release
        // writes it without knowing the column.
        if (! $table instanceof StatementTarget || $statement->migration->createsTable($table->qualifiedName())) {
            return null;
        }

        return match ($statement->kind) {
            StatementKind::AddColumn => $this->addedWithoutAValue($statement),
            StatementKind::AlterColumn => $this->restatedWithoutAValue($statement),
            StatementKind::AlterTable => $this->defaultDroppedFromANotNullColumn($statement),
            default => null,
        };
    }

    /** `ADD COLUMN … NOT NULL` with nothing that gives a row a value when it leaves the column out. */
    private function addedWithoutAValue(MigrationStatementView $statement): ?string
    {
        foreach ($statement->columnDefinitions ?? [] as $definition) {
            if ($definition->nullable === false && $definition->hasDefault === false) {
                return 'This column is added NOT NULL with no default to a table an earlier deploy created. '
                    .'The running old release does not know the column and leaves it out of every INSERT, and '
                    .'under strict mode, which Laravel sets on its MySQL connection, each of them fails with '
                    .'1364 the moment the migration lands. Give the column a default, or add it nullable, '
                    .'ship a release that writes it, and make it NOT NULL only in a LATER deploy. '.self::LIMIT;
            }
        }

        return null;
    }

    /**
     * A `MODIFY` that leaves a column refusing NULL with no default, where the run says a row could
     * leave it out until now: it took NULL, or it had a default. One `Schema::table()` with several
     * `->change()` writes a single statement that restates each of those columns, and each definition
     * in it is read on its own.
     */
    private function restatedWithoutAValue(MigrationStatementView $statement): ?string
    {
        // A CHANGE carries no definition, because it renames the column, and stays silent here.
        foreach ($statement->columnDefinitions ?? [] as $definition) {
            $after = ColumnNullabilityBefore::definedAs($definition);

            if (! $after instanceof ColumnNullabilityBefore || $after->nullable || $after->hasDefault) {
                continue;
            }

            $before = ColumnNullabilityBefore::of($statement, CanonicalName::bare($definition->name));

            if (! $before instanceof ColumnNullabilityBefore || (! $before->nullable && ! $before->hasDefault)) {
                continue;
            }

            if ($before->nullable) {
                return 'This MODIFY makes a column that took NULL until now refuse it, and the new definition '
                    .'gives it no default. Every INSERT of the running old release that leaves the column out '
                    .'fails with 1364 the moment the migration lands. Give the column a default in the same '
                    .'definition, or make it NOT NULL only in a LATER deploy, after the release that writes the '
                    .'column. '.self::LIMIT;
            }

            return 'This MODIFY drops the default of a column that refuses NULL. MySQL keeps no attribute a '
                ."redefinition leaves out, and Laravel's ->change() writes the whole column again, so a column "
                .'that had a default loses it whenever ->default() is left off. Every INSERT of the running old '
                .'release that leaves the column out fails with 1364 the moment the migration lands. Restate '
                .'the default in ->change(), or drop it only in a LATER deploy, after the release that writes '
                .'the column. '.self::LIMIT;
        }

        return null;
    }

    /** `ALTER [COLUMN] … DROP DEFAULT` on a column that had one and refuses NULL. */
    private function defaultDroppedFromANotNullColumn(MigrationStatementView $statement): ?string
    {
        if (preg_match_all(self::DROP_DEFAULT, $statement->canonical, $matches) === 0) {
            return null;
        }

        foreach (array_unique(array_map(CanonicalName::bare(...), $matches[1])) as $column) {
            $before = ColumnNullabilityBefore::of($statement, $column);

            if (! $before instanceof ColumnNullabilityBefore || ! $before->hasDefault || $before->nullable) {
                continue;
            }

            return 'This statement drops the default of a column that refuses NULL. Every INSERT of the '
                .'running old release that leaves the column out fails with 1364 the moment the migration '
                .'lands. Drop the default only in a LATER deploy, after the release that writes the column. '
                .self::LIMIT;
        }

        return null;
    }
}
