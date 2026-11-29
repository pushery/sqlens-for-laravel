<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Rules\Support;

use Pushery\SQLens\Canonical\CanonicalName;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementTarget;
use Pushery\SQLens\Subjects\MigrationStatementDigest;
use Pushery\SQLens\Subjects\MigrationStatementView;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * Whether a column takes NULL and whether it has a default when a statement runs, as far as the
 * statements the run executed before it say.
 *
 * The same reading {@see ColumnTypeBefore} does for the type, and with the same limits. A migration
 * says what a column is where it creates it, and changes it through `ALTER COLUMN … SET NOT NULL`,
 * `DROP NOT NULL`, `SET DEFAULT` and `DROP DEFAULT`. A CI run over every migration of a project
 * starts from an empty schema and sees each table created. What cannot be followed ends the reading
 * with the answer a migration read alone gives, not known: a rename, a statement nobody could
 * classify, a table of the same name under another qualification, a definition whose modifiers were
 * not read, a run that could not read one of its migrations.
 *
 * Why a rule needs this rather than the statement alone: Laravel's `->change()` restates every
 * modifier of the column, so a widened `varchar` writes `SET NOT NULL` and `DROP DEFAULT` whether or
 * not either changes anything. Only what the column was before tells a restatement from a change.
 */
final readonly class ColumnNullabilityBefore
{
    /** `ALTER COLUMN <name> SET NOT NULL`, `DROP NOT NULL`, `SET DEFAULT …` or `DROP DEFAULT`. */
    private const string CHANGE = '/\bALTER\s+COLUMN\s+('.CanonicalName::PATTERN.')\s+(SET|DROP)\s+(NOT\s+NULL|DEFAULT)\b/i';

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

    /**
     * What one statement's `ALTER COLUMN` clauses do to the named column: the changes in the order they
     * stand, each as `[SET|DROP, NOT NULL|DEFAULT]`.
     *
     * @return list<array{0: string, 1: string}>
     */
    public static function changesIn(string $canonical, string $column): array
    {
        if (preg_match_all(self::CHANGE, $canonical, $matches, PREG_SET_ORDER) === 0) {
            return [];
        }

        $changes = [];

        foreach ($matches as $match) {
            if (CanonicalName::bare($match[1]) === $column) {
                $changes[] = [strtoupper($match[2]), (string) preg_replace('/\s+/', ' ', strtoupper($match[3]))];
            }
        }

        return $changes;
    }

    /**
     * The state after the given changes, starting from this one.
     *
     * @param  list<array{0: string, 1: string}>  $changes
     */
    public function after(array $changes): self
    {
        $nullable = $this->nullable;
        $hasDefault = $this->hasDefault;

        foreach ($changes as [$verb, $what]) {
            if ($what === 'NOT NULL') {
                $nullable = $verb === 'DROP';
            } else {
                $hasDefault = $verb === 'SET';
            }
        }

        return new self($nullable, $hasDefault);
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
                // IF NOT EXISTS does nothing to a table or column that is already there.
                StatementKind::CreateTable => str_contains($action->canonical, 'IF NOT EXISTS') ? null : self::definedIn($action, $column),
                StatementKind::AddColumn => self::names($action, $column) ? self::definedIn($action, $column) : $state,
                StatementKind::DropColumn => self::names($action, $column) ? null : $state,
                StatementKind::DropTable, StatementKind::Rename, StatementKind::Unknown, null => null,
                default => $state,
            };
        }

        // A change of the column that ran says what it is from then on.
        $changes = self::namesTheTable($digest, $table) ? self::changesIn($digest->canonical, $column) : [];

        return $state instanceof self && $changes !== [] ? $state->after($changes) : $state;
    }

    /** What a statement defines the column as, or null when it defines nothing it could read. */
    private static function definedIn(MigrationStatementDigest $action, string $column): ?self
    {
        foreach ($action->columnDefinitions ?? [] as $definition) {
            if (CanonicalName::bare($definition->name) === $column) {
                return $definition->nullable === null || $definition->hasDefault === null ? null : new self($definition->nullable, $definition->hasDefault);
            }
        }

        return null;
    }

    /** Whether an action names the column as one it adds or drops. */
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
