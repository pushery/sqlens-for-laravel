<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Rules\Support;

use Pushery\SQLens\Canonical\CanonicalName;
use Pushery\SQLens\Canonical\ColumnDefinition;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementTarget;
use Pushery\SQLens\Subjects\MigrationStatementDigest;
use Pushery\SQLens\Subjects\MigrationStatementView;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * Whether a column takes NULL and whether it has a default when a statement runs, as far as the
 * statements the run executed before it say.
 *
 * The MySQL side of the reading of the same name in the PostgreSQL driver, and the difference is in
 * how the engine changes a column. PostgreSQL changes one property at a time,
 * `SET NOT NULL` or `DROP DEFAULT`. MySQL restates the column whole with `MODIFY`, and keeps no
 * attribute the new definition leaves out. So the reading follows the last definition the run wrote:
 * the `CREATE TABLE` that made the column, the `ADD COLUMN` that added it, or the `MODIFY` that
 * restated it. After it, `ALTER [COLUMN] … SET DEFAULT` and `DROP DEFAULT` change the default alone.
 *
 * A CI run over every migration of a project starts from an empty schema and sees each table created.
 * What cannot be followed ends the reading with the answer a migration read alone gives, not known: a
 * `CHANGE`, which renames the column while it restates it, a rename of the table, a statement nobody
 * could classify, a table of the same name under another qualification, a definition whose modifiers
 * were not read, a run that could not read one of its migrations.
 *
 * Why a rule needs this rather than the statement alone: Laravel's `->change()` writes the whole
 * column again, so widening a `varchar` writes `NOT NULL` and leaves out any default whether or not
 * either changes anything. Only what the column was before tells a restatement from a change.
 */
final readonly class ColumnNullabilityBefore
{
    /** `ALTER [COLUMN] <name> SET DEFAULT …` or `DROP DEFAULT`, which leave the rest of the definition as it is. */
    private const string DEFAULT_CHANGE = '/\bALTER\s+(?:COLUMN\s+)?('.CanonicalName::PATTERN.')\s+(SET|DROP)\s+DEFAULT\b/i';

    private function __construct(
        /** Whether the column takes NULL. */
        public bool $nullable,
        /** Whether a row that leaves the column out still gets a value. */
        public bool $hasDefault,
    ) {}

    /** What the run says about the named column of the statement's table, or null when it does not say. */
    public static function of(MigrationStatementView $statement, string $column): ?self
    {
        $table = $statement->soleTarget(SchemaObjectType::Table);
        $before = $statement->migration->statementsBefore($statement->statementIndex);

        if (! $table instanceof StatementTarget || $before === null) {
            return null;
        }

        $state = null;

        foreach ($before as $digest) {
            $state = self::through($digest, $state, $table, $column);
        }

        return $state;
    }

    /** What one definition says about its column, or null when its modifiers were not read. */
    public static function definedAs(ColumnDefinition $definition): ?self
    {
        return $definition->nullable === null || $definition->hasDefault === null ? null : new self($definition->nullable, $definition->hasDefault);
    }

    /**
     * What one statement's `ALTER [COLUMN] … SET DEFAULT` and `DROP DEFAULT` clauses do to the named
     * column, in the order they stand: true where a clause sets a default, false where it drops one.
     *
     * @return list<bool>
     */
    public static function defaultChangesIn(string $canonical, string $column): array
    {
        if (preg_match_all(self::DEFAULT_CHANGE, $canonical, $matches, PREG_SET_ORDER) === 0) {
            return [];
        }

        $changes = [];

        foreach ($matches as $match) {
            if (CanonicalName::bare($match[1]) === $column) {
                $changes[] = strtoupper($match[2]) === 'SET';
            }
        }

        return $changes;
    }

    /** The same column with a default set or dropped, and its nullability as it was. */
    public function withDefault(bool $hasDefault): self
    {
        return new self($this->nullable, $hasDefault);
    }

    /** The column's state after one earlier statement, given what it was before that statement. */
    private static function through(MigrationStatementDigest $digest, ?self $state, StatementTarget $table, string $column): ?self
    {
        foreach ($digest->andItsActions() as $action) {
            $named = array_filter(
                $action->targets,
                static fn (StatementTarget $target): bool => $target->type === SchemaObjectType::Table && $target->identifier->name->canonical === $table->identifier->name->canonical,
            );

            // A statement about other tables leaves the column as it was. One nobody classified names
            // no target at all, so for that one the text is all there is to go on.
            if ($named === []) {
                $state = in_array($action->kind, [null, StatementKind::Unknown], true) && stripos($action->canonical, $table->identifier->name->canonical) !== false ? null : $state;

                continue;
            }

            // The same name under another qualification is another table, or this one in a spelling
            // the reading cannot match: either way, what it does is not followed.
            if (array_any($named, static fn (StatementTarget $target): bool => $target->qualifiedName() !== $table->qualifiedName())) {
                $state = null;

                continue;
            }

            $state = match ($action->kind) {
                // IF NOT EXISTS does nothing to a table that is already there.
                StatementKind::CreateTable => str_contains($action->canonical, 'IF NOT EXISTS') ? null : self::definedIn($action, $column),
                // A MODIFY restates the column whole. A CHANGE carries no definition, because it
                // renames the column it restates, so for that one the reading ends.
                StatementKind::AddColumn, StatementKind::AlterColumn => self::names($action, $column) ? self::definedIn($action, $column) : $state,
                StatementKind::DropColumn => self::names($action, $column) ? null : $state,
                StatementKind::DropTable, StatementKind::Rename, StatementKind::Unknown, null => null,
                default => $state,
            };
        }

        // A default set or dropped on its own changes the default and nothing else.
        foreach (self::namesTheTable($digest, $table) ? self::defaultChangesIn($digest->canonical, $column) : [] as $hasDefault) {
            $state = $state?->withDefault($hasDefault);
        }

        return $state;
    }

    /** What a statement defines the column as, or null when it defines nothing it could read. */
    private static function definedIn(MigrationStatementDigest $action, string $column): ?self
    {
        foreach ($action->columnDefinitions ?? [] as $definition) {
            if (CanonicalName::bare($definition->name) === $column) {
                return self::definedAs($definition);
            }
        }

        return null;
    }

    /** Whether an action names the column as one it adds, restates or drops. */
    private static function names(MigrationStatementDigest $action, string $column): bool
    {
        return array_any($action->targets, static fn (StatementTarget $target): bool => $target->type === SchemaObjectType::Column && CanonicalName::bare($target->qualifiedName()) === $column);
    }

    /** Whether a statement acts on the table under the qualification the judged statement uses. */
    private static function namesTheTable(MigrationStatementDigest $digest, StatementTarget $table): bool
    {
        return array_any($digest->targets, static fn (StatementTarget $target): bool => $target->type === SchemaObjectType::Table && $target->qualifiedName() === $table->qualifiedName());
    }
}
