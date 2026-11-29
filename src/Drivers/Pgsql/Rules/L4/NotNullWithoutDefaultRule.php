<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Rules\L4;

use Override;
use Pushery\SQLens\Canonical\CanonicalName;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementTarget;
use Pushery\SQLens\Contracts\ProvidesRemediation;
use Pushery\SQLens\Drivers\Pgsql\Rules\AbstractPgsqlSafetyRule;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\ColumnNullabilityBefore;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\SetNotNullChange;
use Pushery\SQLens\Findings\Confidence;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\RemediationPayload;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Remediation\NoSafeSequenceTemplate;
use Pushery\SQLens\Rules\RuleDriverNotes;
use Pushery\SQLens\Rules\StabilityTier;
use Pushery\SQLens\Subjects\MigrationStatementView;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * A column that refuses NULL and has no default breaks every `INSERT` of a still-running old
 * application version that leaves the column out: the old code does not know the column, writes no
 * value, and PostgreSQL answers `23502`.
 *
 * Level 2 asks how long `SET NOT NULL` holds its lock while it scans; this level asks who writes the
 * column. Between `migrate` and the switch the previous release serves the migrated schema, for
 * seconds on every deploy, and until a deploy comes through when a step after `migrate` fails.
 *
 * Three statements reach that state, each on a table the same migration did not create:
 *
 * - `ADD COLUMN … NOT NULL` with no default, generated value, identity or serial type. On a table
 *   that holds rows PostgreSQL refuses the statement itself; on an empty one the release before it
 *   breaks.
 * - `SET NOT NULL` on a column the run knows took NULL until then, where no default is left after
 *   the statement.
 * - `DROP DEFAULT` on a column the run knows had one, where it still refuses NULL after the
 *   statement.
 *
 * The last two are read against what the column was before ({@see ColumnNullabilityBefore}), and that
 * is the whole design: Laravel's `->change()` restates every modifier, so widening a `varchar` writes
 * `SET NOT NULL` and `DROP DEFAULT` whether or not either changes anything. Where the run does not
 * say what the column was, a `--file` run or a gap, the rule stays silent rather than report every
 * restatement. What it does report of `->change()` is real: a column that kept a default loses it
 * whenever `->default()` is left off.
 *
 * It is `heuristic` for the reason {@see DropWithoutDeployWindowRule} is: SQLens sees the SQL, not
 * whether the code that leaves the column out is already gone.
 */
final class NotNullWithoutDefaultRule extends AbstractPgsqlSafetyRule implements ProvidesRemediation
{
    private const string LIMIT = 'SQLens reads only the SQL, not your application code, so treat this as a prompt to '
        .'confirm the window, not a proof that it is missing.';

    /** The considered `none`, built once. */
    private readonly NoSafeSequenceTemplate $noSafeSequence;

    public function __construct(string $projectRoot, ?RuleDriverNotes $driverNotes = null)
    {
        parent::__construct($projectRoot, $driverNotes);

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
        return 'PG.L4.NOT_NULL_WITHOUT_DEFAULT';
    }

    public function level(): Level
    {
        return Level::BackwardCompatibility;
    }

    /** Online: the break is in the writes of the release before, not in a lock. */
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
        $table = $statement->soleSubjectTarget(SchemaObjectType::Table) ?? $statement->soleTarget(SchemaObjectType::Table);

        // A table created in this same migration never existed for a prior deploy, so no release
        // writes it without knowing the column.
        if (! $table instanceof StatementTarget || $statement->migration->createsTable($table->qualifiedName())) {
            return null;
        }

        if ($statement->is(StatementKind::AddColumn)) {
            return $this->addedWithoutAValue($statement);
        }

        if (! $statement->is(StatementKind::AlterTable) && ! $statement->is(StatementKind::AddConstraint)) {
            return null;
        }

        return $this->setNotNullWithoutAValue($statement) ?? $this->defaultDroppedFromANotNullColumn($statement);
    }

    /** `ADD COLUMN … NOT NULL` with nothing that gives a row a value when it leaves the column out. */
    private function addedWithoutAValue(MigrationStatementView $statement): ?string
    {
        foreach ($statement->columnDefinitions ?? [] as $definition) {
            if ($definition->nullable === false && $definition->hasDefault === false) {
                return 'This column is added NOT NULL with no default to a table an earlier deploy created. On a '
                    .'table that holds rows PostgreSQL refuses the statement, and on an empty one every INSERT '
                    .'of the running old release that leaves the column out fails with 23502 the moment the '
                    .'migration lands. Give the column a default, or add it nullable, ship a release that writes '
                    .'it, and SET NOT NULL only in a LATER deploy. '.self::LIMIT;
            }
        }

        return null;
    }

    /** `SET NOT NULL` on a column that took NULL until now, with no default left after the statement. */
    private function setNotNullWithoutAValue(MigrationStatementView $statement): ?string
    {
        $change = SetNotNullChange::of($statement);

        if (! $change instanceof SetNotNullChange) {
            return null;
        }

        $before = ColumnNullabilityBefore::of($statement, $change->name());

        if (! $before instanceof ColumnNullabilityBefore || ! $before->nullable) {
            return null;
        }

        $after = $before->after(ColumnNullabilityBefore::changesIn($statement->canonical, $change->name()));

        if ($after->hasDefault) {
            return null;
        }

        return 'SET NOT NULL makes a column that took NULL until now refuse it, and the column has no default. '
            .'Every INSERT of the running old release that leaves the column out fails with 23502 the moment '
            .'the migration lands. Give the column a default first, or set NOT NULL only in a LATER deploy, '
            .'after the release that writes the column. '.self::LIMIT;
    }

    /** `DROP DEFAULT` on a column that had one and still refuses NULL after the statement. */
    private function defaultDroppedFromANotNullColumn(MigrationStatementView $statement): ?string
    {
        if (preg_match_all('/\bALTER\s+COLUMN\s+('.CanonicalName::PATTERN.')\s+DROP\s+DEFAULT\b/i', $statement->canonical, $matches) === 0) {
            return null;
        }

        foreach (array_unique(array_map(CanonicalName::bare(...), $matches[1])) as $column) {
            $before = ColumnNullabilityBefore::of($statement, $column);

            if (! $before instanceof ColumnNullabilityBefore || ! $before->hasDefault) {
                continue;
            }

            $after = $before->after(ColumnNullabilityBefore::changesIn($statement->canonical, $column));

            if (! $after->nullable && ! $after->hasDefault) {
                return "This statement drops the default of a column that refuses NULL. Laravel's ->change() "
                    .'writes DROP DEFAULT whenever ->default() is left off, so a column that kept a default '
                    .'loses it here, and every INSERT of the running old release that leaves the column out '
                    .'fails with 23502 the moment the migration lands. Restate the default in ->change(), or '
                    .'drop it only in a LATER deploy, after the release that writes the column. '.self::LIMIT;
            }
        }

        return null;
    }
}
