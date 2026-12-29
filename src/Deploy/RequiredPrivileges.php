<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

use Pushery\SQLens\Attributes\DoBlockPrivilege;
use Pushery\SQLens\Canonical\StatementAction;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StatementTarget;
use Pushery\SQLens\Canonical\TargetRole;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What the migration role must be allowed to do, derived from the pending statements.
 *
 * Every grant check needs this and none of them should compute it: three derivations of one question
 * are three chances to disagree, and the one that drifted would decide whichever check read it.
 *
 * ## It reads the capture and nothing else
 *
 * No database, no locks, no second parse. The statements already carry their kind and their targets
 * — the classification this run produced — so this is a mapping, not an analysis. Parsing the SQL
 * here would be a second opinion that can contradict the report printed beside it.
 *
 * ## Why an unrecognized statement produces a requirement rather than nothing
 *
 * Silence and "needs no privilege" are the same value in a list. A statement whose kind this build
 * cannot resolve therefore produces a requirement with a named reason and no class, so a check
 * downstream reports `undetermined` instead of certifying a role it never tested against that
 * object.
 *
 * ## A recognized statement without a target is the driver's question
 *
 * The classifier keeps a session setting, a comment and a row security policy without a target on
 * purpose, so an empty target set does not mean "unrecognized". What such a statement needs is a
 * question about the engine: `SET LOCAL lock_timeout` needs nothing any role lacks, which the lock
 * rules rely on when they ask a migration to open with it, while `SET ROLE` needs a membership. The
 * driver answers it through {@see TargetlessPrivileges}, and only where it cannot does the statement
 * stay underivable.
 *
 * ## What a statement needs beside its own objects is the driver's question too
 *
 * One right per object is the whole answer for most statements. Where an engine asks for more, the
 * right to create in the schema of the table a statement renames for one, the driver adds it through
 * {@see FurtherPrivileges}. Where it asks for another right than the kind stands for, as MySQL does for
 * an `ALTER TABLE` that empties a partition, the driver's answer takes the kind's place. So it does for a
 * statement that writes rows: `INSERT`, `UPDATE` and `DELETE` are one kind and three rights.
 *
 * ## A block of code is the one open question a migration may answer
 *
 * A `DO` block runs code, and no reading of the statement tells what that code needs. Its migration
 * can say so with {@see DoBlockPrivilege}, read by the pre-scan and
 * handed over in {@see PendingWork::declaredFor()}: the declared rights take the block's place and
 * are checked like any other. A block in a migration that declares nothing stays open.
 *
 * ## What the run creates for its session asks for nothing afterwards
 *
 * A temporary table belongs to the role that creates it and lands in no schema. The later statements that fill,
 * index or drop it name it like any other table, and no catalog holds it at the time of the check, so what they
 * need on it is left out rather than asked about in the schema a new table would land in.
 *
 * A name counts as that of a temporary relation from the statement that creates it until one drops it, also with
 * `DROP TEMPORARY TABLE` or under `pg_temp`, and for one with `ON COMMIT DROP` until its migration ends. A rename
 * moves it to the new name. The rename asks for nothing under the old name, and under the new one for what the driver
 * names there, which on MySQL is `CREATE` and `INSERT`. A table that goes by a name let go of this way is asked about
 * like any other.
 *
 * This follows the names the statements write, and it is wrong where those do not tell. `RENAME TABLE` on MySQL
 * renames no temporary table, yet where one has the old name it is read as a statement about that one, and the rights
 * on the table it renames are not asked. `ON COMMIT DROP` outside a transaction drops the table at once, while its
 * name counts until the migration ends. What `DISCARD` drops is not seen. A temporary table handed to another role
 * keeps counting as the run's own. And a name is compared as written, so one with its database and the same one
 * without are two names, although MySQL reaches one temporary table under both.
 */
final readonly class RequiredPrivileges
{
    /**
     * How a statement kind maps onto what the role must be allowed to do.
     *
     * `Ownership` rather than `Alter` for every in-place change, and that is the decision this map
     * exists to record: on PostgreSQL `ALTER TABLE` cannot be granted at all. Filing it as a
     * privilege would let a check advise "grant ALTER on that table" — advice nobody can follow,
     * delivered inside a deploy window.
     */
    private const array BY_KIND = [
        'create_table' => PrivilegeClass::Create,
        'create_index' => PrivilegeClass::Create,
        'create_fulltext_index' => PrivilegeClass::Create,
        'create_spatial_index' => PrivilegeClass::Create,
        'drop_table' => PrivilegeClass::Drop,
        'drop_index' => PrivilegeClass::Drop,
        // A schema drop needs OWNERSHIP of the schema, not a grant — PostgreSQL does not make
        // `DROP` grantable. Classed as Drop rather than Ownership for the same reason `drop_table`
        // is: the two classes exist so a project can be told which of them it is short of, and the
        // check asks the ownership question for both.
        'drop_schema' => PrivilegeClass::Drop,
        // Not a drop: the owner of the schema may drop a table on PostgreSQL and may not empty it, and
        // `TRUNCATE` can be granted there. MySQL asks for `DROP`, which its driver knows.
        'truncate_table' => PrivilegeClass::Truncate,
        'alter_table' => PrivilegeClass::Ownership,
        'add_column' => PrivilegeClass::Ownership,
        'alter_column' => PrivilegeClass::Ownership,
        'drop_column' => PrivilegeClass::Ownership,
        'add_constraint' => PrivilegeClass::Ownership,
        'add_primary_key' => PrivilegeClass::Ownership,
        'drop_constraint' => PrivilegeClass::Ownership,
        'rename' => PrivilegeClass::Ownership,
        // The ALTERED table's need. The referenced side is no longer decided here — it is decided
        // per target from the role, because this one kind names objects with two different needs
        // and a single class per statement necessarily gets one of them wrong.
        'add_foreign_key' => PrivilegeClass::Ownership,
        'dml' => PrivilegeClass::Write,
    ];

    /**
     * The requirements this pending set implies, deduplicated and deterministically ordered.
     *
     * Without the driver's {@see TargetlessPrivileges}, every statement without a target stays
     * underivable, and without its {@see FurtherPrivileges} only the rights on the named objects are
     * asked.
     *
     * @return list<PrivilegeRequirement>
     */
    public static function forPending(PendingWork $pending, ?TargetlessPrivileges $targetless = null, ?FurtherPrivileges $further = null): array
    {
        $requirements = [];
        $temporary = [];
        $before = -1;

        foreach ($pending->statements as $statement) {
            // The statements of each migration are counted from zero, so a number that does not go up belongs to the
            // next one, and what its predecessor created until the commit is gone.
            if ($statement->sequence <= $before) {
                $temporary = array_filter($temporary, static fn (bool $untilCommit): bool => ! $untilCommit);
            }

            $before = $statement->sequence;
            $needed = self::neededBy($statement, $pending, $targetless, $further);
            $renamed = self::renamedTemporaries($needed, $temporary);

            foreach ($needed as $requirement) {
                $name = self::sessionName($requirement->object);

                if ($requirement->onlyLetsGo) {
                    unset($temporary[$name]);

                    continue;
                }

                // Renaming a temporary relation asks for nothing under its old name. What a driver names under the new one
                // is needed all the same: MySQL takes CREATE and INSERT there.
                if (isset($renamed[$name]) && self::isAboutARelation($requirement)) {
                    continue;
                }

                if (isset($temporary[$name]) && self::isAboutARelationThatIsThere($requirement)) {
                    if ($requirement->class === PrivilegeClass::Drop) {
                        unset($temporary[$name]);
                    }

                    continue;
                }

                if ($requirement->class === PrivilegeClass::Temporary) {
                    $temporary[$name] = $requirement->untilCommit;
                }

                $requirements[] = $requirement;
            }

            foreach ($renamed as $from => $to) {
                $untilCommit = $temporary[$from];
                unset($temporary[$from]);
                $temporary[$to] = $untilCommit;
            }
        }

        return self::deduplicated(self::withoutWhatIsDropped($requirements));
    }

    /**
     * What one statement of the run needs, in the order its parts are read.
     *
     * @return list<PrivilegeRequirement>
     */
    private static function neededBy(CapturedStatement $statement, PendingWork $pending, ?TargetlessPrivileges $targetless, ?FurtherPrivileges $further): array
    {
        $own = $further?->ownRequirementsOf($statement);
        $requirements = $own ?? [];

        // The statement's own classification is its first action. Each later action of an
        // `ALTER TABLE` list asks for rights of its own: a foreign key behind an `ADD COLUMN`
        // needs REFERENCES on its parent as one alone does. Where the driver knows the rights on
        // the named objects itself, no action is asked.
        $actions = $own === null ? [
            [$statement->statementKind, $statement->targets ?? []],
            ...array_map(static fn (StatementAction $action): array => [$action->kind, $action->targets], $statement->actions),
        ] : [];

        foreach ($actions as $position => [$kind, $targets]) {
            // Only the statement's own classification is the driver's to read: an action of an
            // `ALTER TABLE` list without a target is a list the classifier could not resolve.
            $known = $targets === [] && $position === 0 ? $targetless?->requirementsOf($statement) : null;

            if ($known !== null) {
                $requirements = [...$requirements, ...self::answered($known, $pending->declaredFor($statement))];

                continue;
            }

            if ($targets === []) {
                // No target means no object to ask about — and that is exactly the state that must
                // not vanish. A raw `DO $$ … $$` or a driver-specific form the classifier does not
                // know reaches here, and reporting nothing would tell a check the migration touches
                // nothing at all.
                $requirements[] = PrivilegeRequirement::underivable(
                    '(unresolved)',
                    SchemaObjectType::Table,
                    'privilege_requirement_underivable: this statement names no object this build '
                    .'could resolve, so what the role must be allowed to do could not be derived. '
                    .'It is reported rather than dropped, because an object nobody classified must '
                    .'not look like an object that needs nothing.',
                );

                continue;
            }

            // Read once, outside the loop over targets: the kind belongs to the ACTION, and
            // recomputing it per target invites the two to drift the day one of them grows a case.
            $class = $kind instanceof StatementKind ? self::BY_KIND[$kind->value] ?? null : null;
            $kindLabel = $kind instanceof StatementKind ? $kind->value : '(unclassified)';

            foreach ($targets as $target) {
                // Nobody holds a right on a column, on a constraint or on an index the statement names beside
                // its table: the right to change, to build or to drop one is a right on that table. Asked about
                // by its own name, a column is a relation that is not there.
                if (self::belongsToItsTable($target->type) && self::namesATable($targets)) {
                    continue;
                }

                // Per TARGET, not per statement. A foreign key names three objects with two
                // different needs: ownership of the table being altered, and only REFERENCES on the
                // one being pointed at. A role very often has exactly that split.
                //
                // Measured, and both engines were wrong in opposite directions: PostgreSQL
                // classifies the statement as `add_constraint` and demanded ownership of the
                // referenced table — failing a deploy that would have worked — while MySQL
                // classifies it as `add_foreign_key` and demanded only REFERENCES on the altered
                // one, which lets a predeploy check pass a deploy that then fails.
                //
                // The same holds for an index: it is built ON a table that already exists, and that
                // is a right on the table, not a CREATE in its schema. Measured with the product's own
                // capture: on PostgreSQL a role that may create in the schema but does not own the
                // table passed this check and then failed at `must be owner of table`; on MySQL a user
                // with ALTER on the table was refused for lacking CREATE, and one with CREATE alone
                // passed and failed at `ALTER command denied`. Dropping one is a right on the table too
                // where the statement names it, as MySQL's does; PostgreSQL's `DROP INDEX` names the
                // index alone.
                $targetClass = match (true) {
                    $target->role === TargetRole::Referenced => PrivilegeClass::References,
                    $target->type === SchemaObjectType::Table && self::isAboutAnIndex($kind) => self::indexedTableClass($statement),
                    default => $class,
                };

                $requirements[] = $targetClass instanceof PrivilegeClass
                    ? PrivilegeRequirement::of($target->qualifiedName(), $target->type, $targetClass)
                    : PrivilegeRequirement::underivable(
                        $target->qualifiedName(),
                        $target->type,
                        sprintf(
                            'privilege_requirement_underivable: this build has no privilege mapping '
                            .'for statement kind `%s`, so what the role must be allowed to do on this '
                            .'object is unknown — which is not the same as needing nothing.',
                            $kindLabel,
                        ),
                    );
            }
        }

        return [...$requirements, ...$further?->furtherRequirementsOf($statement) ?? []];
    }

    /**
     * The temporary relations the statement renames, each old name with its new one.
     *
     * @param  list<PrivilegeRequirement>  $needed
     * @param  array<string, bool>  $temporary
     * @return array<string, string>
     */
    private static function renamedTemporaries(array $needed, array $temporary): array
    {
        $renamed = [];

        foreach ($needed as $requirement) {
            $name = self::sessionName($requirement->object);

            if ($requirement->renamedTo !== null && isset($temporary[$name])) {
                $renamed[$name] = $requirement->renamedTo;
            }
        }

        return $renamed;
    }

    /**
     * The name under which a temporary object is kept. PostgreSQL reaches one with the schema `pg_temp` in front of
     * its name as well as without a schema.
     */
    private static function sessionName(string $object): string
    {
        return str_starts_with($object, 'pg_temp.') ? substr($object, strlen('pg_temp.')) : $object;
    }

    /** Whether the requirement is about a relation. Tables, views, sequences and indexes share their names. */
    private static function isAboutARelation(PrivilegeRequirement $requirement): bool
    {
        return in_array($requirement->objectType, [
            SchemaObjectType::Table, SchemaObjectType::View, SchemaObjectType::MaterializedView, SchemaObjectType::Sequence, SchemaObjectType::Index,
        ], true);
    }

    /**
     * Whether the requirement is about a relation the statement finds, and not about one it creates or about an
     * object of another kind.
     *
     * The right on the partitions of a table is one of them, also where it is `CREATE` for their schemas: a
     * temporary table has temporary partitions alone.
     */
    private static function isAboutARelationThatIsThere(PrivilegeRequirement $requirement): bool
    {
        return self::isAboutARelation($requirement)
            && ($requirement->class !== PrivilegeClass::Create || $requirement->onItsSchema || $requirement->below instanceof DescendantReach)
            && $requirement->class !== PrivilegeClass::Temporary;
    }

    /**
     * The driver's answer, with each open question of a block of code replaced by what the block's
     * migration declares it needs.
     *
     * Only a block of code is replaced. Its rights depend on the code it runs, and the migration's
     * author is the one who knows them; every other open question stays open, because a declaration
     * about the blocks of a migration says nothing about its other statements.
     *
     * @param  list<PrivilegeRequirement>  $known
     * @param  list<PrivilegeRequirement>  $declared
     * @return list<PrivilegeRequirement>
     */
    private static function answered(array $known, array $declared): array
    {
        if ($declared === []) {
            return $known;
        }

        $answered = [];

        foreach ($known as $requirement) {
            $answered = $requirement->isCodeBlock() ? [...$answered, ...$declared] : [...$answered, $requirement];
        }

        return $answered;
    }

    /**
     * The requirements without the ownership of an object to be replaced that an earlier statement of the run
     * drops. Nothing is left to replace then, and the statement creates a new object.
     *
     * @param  list<PrivilegeRequirement>  $requirements  in the order of the statements
     * @return list<PrivilegeRequirement>
     */
    private static function withoutWhatIsDropped(array $requirements): array
    {
        $dropped = [];
        $kept = [];

        foreach ($requirements as $requirement) {
            if ($requirement->class === PrivilegeClass::Drop) {
                $dropped[] = $requirement;
            }

            if (! $requirement->replaces || ! array_any($dropped, static fn (PrivilegeRequirement $drop): bool => self::freesTheNameOf($drop, $requirement))) {
                $kept[] = $requirement;
            }
        }

        return $kept;
    }

    /**
     * Whether dropping the one object frees the name the other one is created under.
     *
     * Relations share their names, so a dropped table makes room for a view, while routines and schemas have
     * names of their own. A drop can name a routine without its argument types, and it means the one of that
     * name then.
     */
    private static function freesTheNameOf(PrivilegeRequirement $dropped, PrivilegeRequirement $created): bool
    {
        return $dropped->objectType !== SchemaObjectType::Schema
            && ($dropped->objectType === SchemaObjectType::Routine) === ($created->objectType === SchemaObjectType::Routine)
            && ($created->object === $dropped->object || str_starts_with($created->object, $dropped->object.'('));
    }

    /** Whether the statement builds or drops an index, which is a right on the table it names. */
    private static function isAboutAnIndex(?StatementKind $kind): bool
    {
        return in_array($kind, [StatementKind::CreateIndex, StatementKind::CreateFulltextIndex, StatementKind::CreateSpatialIndex, StatementKind::DropIndex], true);
    }

    /** Whether an object of this type is a part of its table, so that the right on it is one on the table. */
    private static function belongsToItsTable(SchemaObjectType $type): bool
    {
        return in_array($type, [SchemaObjectType::Column, SchemaObjectType::Constraint, SchemaObjectType::Index], true);
    }

    /**
     * Whether a table stands among the targets of an action.
     *
     * @param  list<StatementTarget>  $targets
     */
    private static function namesATable(array $targets): bool
    {
        return array_any($targets, static fn (StatementTarget $target): bool => $target->type === SchemaObjectType::Table);
    }

    /**
     * The right an index needs on its table, read from how the statement adds or drops it.
     *
     * `ALTER TABLE … ADD INDEX` and `… DROP INDEX`, the forms Laravel writes on MySQL, are alterations of
     * the table on every engine, so each is ownership (`ALTER` on MySQL). `CREATE INDEX` and
     * `DROP INDEX … ON` are a right of their own: the owner on PostgreSQL, `INDEX` on MySQL. Measured on
     * MySQL: a user holding INDEX alone runs the second form of each and is refused the first, and a user
     * holding ALTER alone the other way round.
     */
    private static function indexedTableClass(CapturedStatement $statement): PrivilegeClass
    {
        return preg_match('/^\s*ALTER\b/i', $statement->judgedSql() ?? '') === 1
            ? PrivilegeClass::Ownership
            : PrivilegeClass::Index;
    }

    /**
     * @param  list<PrivilegeRequirement>  $requirements
     * @return list<PrivilegeRequirement>
     */
    private static function deduplicated(array $requirements): array
    {
        $byKey = [];

        foreach ($requirements as $requirement) {
            $byKey[$requirement->sortKey()] = $requirement;
        }

        // Sorted by the key rather than left in statement order: two runs over an unchanged set of
        // migrations must produce byte-identical output, and statement order is a fact about how
        // somebody wrote the migration rather than about what it needs.
        ksort($byKey);

        return array_values($byKey);
    }
}
