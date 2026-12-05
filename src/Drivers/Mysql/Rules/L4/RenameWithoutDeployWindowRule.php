<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Rules\L4;

use Override;
use Pushery\SQLens\Canonical\CanonicalName;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementTarget;
use Pushery\SQLens\Contracts\ProvidesRemediation;
use Pushery\SQLens\Drivers\Mysql\Rules\AbstractMysqlRule;
use Pushery\SQLens\Findings\Confidence;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\RemediationPayload;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Remediation\ExpandContractTemplate;
use Pushery\SQLens\Remediation\NoSafeSequenceTemplate;
use Pushery\SQLens\Rules\StabilityTier;
use Pushery\SQLens\Subjects\MigrationStatementDigest;
use Pushery\SQLens\Subjects\MigrationStatementView;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * A `RENAME` of a table or a column breaks any still-running old application version the moment the
 * migration lands, on MySQL exactly as on PostgreSQL: that version reads and writes the old name, and the
 * name is gone.
 *
 * The deploy window is a property of what still runs in front of the database, not of the engine, so this
 * rule reads like its PostgreSQL sibling on purpose. Only the statements differ. MySQL writes four forms that
 * reach the rule:
 *
 * - `RENAME TABLE <a> TO <b>`, which `Schema::rename()` writes, renames the table.
 * - `ALTER TABLE <a> RENAME [TO | AS] <b>` renames the table as well.
 * - `ALTER TABLE <t> RENAME COLUMN <old> TO <new>`, which `renameColumn()` writes, renames a column.
 * - `ALTER TABLE <t> RENAME INDEX | KEY …`, which `renameIndex()` writes, renames an index and stays
 *   silent. A query names an index only in an index hint, such as `forceIndex()`, and a project that hints
 *   an index it renames checks that query itself.
 *
 * It stays silent where no prior deploy can have known the old name: on a table this migration creates,
 * and for a column this migration adds before it renames it. It is openly `heuristic` for the reason
 * {@see DropWithoutDeployWindowRule} is: SQLens sees the SQL, not whether the code that uses the old name is
 * already gone, so the finding names the safe sequence as a prompt to check.
 */
final class RenameWithoutDeployWindowRule extends AbstractMysqlRule implements ProvidesRemediation
{
    /** The index form, which renames a name a query uses only in an index hint. */
    private const string INDEX = '/\bRENAME\s+(?:INDEX|KEY)\b/i';

    /** The column form, with the old and the new name. */
    private const string COLUMN = '/\bRENAME\s+COLUMN\s+('.CanonicalName::PATTERN.')\s+TO\s+('.CanonicalName::PATTERN.')/i';

    /** The staged sequence for a column, built once. */
    private readonly ExpandContractTemplate $expandContract;

    /** The considered `none` for a table, built once. */
    private readonly NoSafeSequenceTemplate $noSafeSequence;

    public function __construct(string $projectRoot)
    {
        parent::__construct($projectRoot);
        $this->expandContract = new ExpandContractTemplate;
        $this->noSafeSequence = new NoSafeSequenceTemplate;
    }

    /**
     * What follows a flagged rename, by what it renames.
     *
     * A column has the staged sequence: the new name is added next to the old one, a release writes both, a
     * back-fill copies the rest, the reads switch, and the old column goes in a later release. A table has no
     * such form, because it cannot stand under two names, so it gets a considered `none` whose note names the
     * two ways that remain.
     *
     * Null for a statement this rule does not report, so a fix never travels without its finding.
     */
    public function remediationFor(MigrationStatementView $statement): ?RemediationPayload
    {
        if ($this->judge($statement) === null) {
            return null;
        }

        if (preg_match(self::COLUMN, $statement->canonical, $renamed) !== 1) {
            return $this->noSafeSequence->payload(
                'sqlens::messages.remediation.no_safe_sequence.rename_table_mysql',
                'sqlens::messages.remediation.no_safe_sequence.rename_verification',
                $this->id(),
                $this->downtimeClass(),
            );
        }

        $context = ['old_column' => $renamed[1], 'new_column' => $renamed[2]];
        $table = $statement->soleTarget(SchemaObjectType::Table);

        if ($table instanceof StatementTarget) {
            $context['table'] = $table->qualifiedName();
        }

        return $this->expandContract->payload($context, $this->id(), $this->downtimeClass());
    }

    public function id(): string
    {
        return 'MY.L4.RENAME_WITHOUT_DEPLOY_WINDOW';
    }

    public function level(): Level
    {
        return Level::BackwardCompatibility;
    }

    /** Online: the rename changes a name in the dictionary; the break is in the code that still uses the old one. */
    #[Override]
    public function downtimeClass(): DowntimeClass
    {
        return DowntimeClass::Online;
    }

    /** Heuristic: the tool sees the SQL, not whether the old application version still uses the name. */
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
        if (! $statement->is(StatementKind::Rename)) {
            return null;
        }

        $table = $statement->soleTarget(SchemaObjectType::Table);

        // A table created in this same migration never existed for a prior deploy, and neither did any of
        // its columns.
        if ($table instanceof StatementTarget && $statement->migration->createsTable($table->qualifiedName())) {
            return null;
        }

        $canonical = $statement->canonical;

        if (preg_match(self::INDEX, $canonical) === 1) {
            return null;
        }

        if (preg_match(self::COLUMN, $canonical, $renamed) !== 1) {
            return 'Renaming this table breaks any running old application version the moment the migration '
                .'lands: it still reads and writes the old name, and the name is gone. Keep the old name '
                .'working through the window, for example with a view under it, and retire it only in a '
                .'LATER deploy, or rename in a deploy that stops the old release first. SQLens reads only '
                .'the SQL, not your application code, so treat this as a prompt to confirm the window, not '
                .'a proof that it is missing.';
        }

        if ($table instanceof StatementTarget && $this->addedEarlierInThisMigration($statement, $table, CanonicalName::bare($renamed[1]))) {
            return null;
        }

        return 'Renaming this column breaks any running old application version the moment the migration '
            .'lands: it still reads and writes the old name, and the name is gone. Make it an '
            .'expand/contract instead: add the new column, ship a release that writes both and reads the '
            .'new one, and drop the old column only in a LATER deploy. SQLens reads only the SQL, not your '
            .'application code, so treat this as a prompt to confirm the window, not a proof that it is '
            .'missing.';
    }

    /**
     * Whether a statement of this migration added the column to the table before the rename runs.
     *
     * Only this migration's own statements count: a column added by an earlier migration may have been
     * deployed with a release that uses it.
     */
    private function addedEarlierInThisMigration(MigrationStatementView $statement, StatementTarget $table, string $column): bool
    {
        foreach ($statement->migration->statements as $digest) {
            if ($digest->index >= $statement->statementIndex) {
                continue;
            }

            foreach ($digest->andItsActions() as $action) {
                if ($action->kind === StatementKind::AddColumn && $this->addsTheColumn($action, $table, $column)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Whether an action names the table under the same qualification, and the column by its bare name. */
    private function addsTheColumn(MigrationStatementDigest $action, StatementTarget $table, string $column): bool
    {
        $onTheTable = array_any(
            $action->targets,
            static fn (StatementTarget $target): bool => $target->type === SchemaObjectType::Table && $target->qualifiedName() === $table->qualifiedName(),
        );

        return $onTheTable && array_any(
            $action->targets,
            static fn (StatementTarget $target): bool => $target->type === SchemaObjectType::Column && CanonicalName::bare($target->qualifiedName()) === $column,
        );
    }
}
