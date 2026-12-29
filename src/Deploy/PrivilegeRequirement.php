<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

use Pushery\SQLens\Attributes\DoBlockPrivilege;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * One thing the migration role must be allowed to do, on one object.
 *
 * ## Why the underivable case lives here rather than being dropped
 *
 * A statement whose class this build cannot resolve — raw SQL with no recognizable target, a DDL
 * form nobody has taught the classifier — produces a requirement with a NULL class and a reason.
 * The alternative is to leave it out, and that is the failure this whole package is built against:
 * an object nobody could classify would then be indistinguishable from an object that needs no
 * privilege, and the check downstream would report a role as sufficient without having looked.
 */
final readonly class PrivilegeRequirement
{
    /** The name the database of the run stands under, which no statement names. */
    public const string DATABASE = '(database)';

    /** The object a block of code is reported under, since it names none of its own. */
    private const string CODE_BLOCK = '(do block)';

    public function __construct(
        public string $object,
        public SchemaObjectType $objectType,
        /** Null when the statement's class could not be resolved — see the class note. */
        public ?PrivilegeClass $class,
        /** Why it could not be resolved; null when it could. */
        public ?string $undeterminedReason = null,
        /** Whether the right is needed on the schema the object is in — see {@see self::createOnSchemaOf()}. */
        public bool $onItsSchema = false,
        /** The tables a `TRUNCATE` empties, where the right is needed on those — see {@see self::truncateOnWhatReferences()}. */
        public ?TruncateReach $reach = null,
        /** The role that is to own the object, as the statement names it — see {@see self::handOver()} and {@see self::newSchema()}. */
        public ?string $newOwner = null,
        /** Whether the right is needed only on an object that is there already — see {@see self::ofWhatIsReplaced()}. */
        public bool $replaces = false,
        /**
         * The columns an `INSERT` has a value for, where the right is needed on what fills the others — see {@see self::usageOfDefaults()}.
         *
         * @var list<string>|null
         */
        public ?array $givenColumns = null,
        /** How far below the table the right is needed, where the statement does not stop there — see {@see self::below()}. */
        public ?DescendantReach $below = null,
        /** Whether the statement creates nothing where an object of the name is there already — see {@see self::ofWhatIsNotThere()}. */
        public bool $unlessThere = false,
        /** Whether the statement goes on without the right and leaves the object out — see {@see self::maintainedWhereAllowed()}. */
        public bool $isLeftOut = false,
        /** Whether an object of the session is gone at the end of its transaction — see {@see self::temporary()}. */
        public bool $untilCommit = false,
        /** Whether the statement creates the schema it names, which takes a right on the database — see {@see self::newSchema()}. */
        public bool $isNew = false,
        /** The name the object goes by afterwards, where the statement that asks for the right renames it. */
        public ?string $renamedTo = null,
        /** Whether this asks for no right and only says that a name is free again — see {@see self::nameLetGo()}. */
        public bool $onlyLetsGo = false,
    ) {}

    public static function of(string $object, SchemaObjectType $type, PrivilegeClass $class, ?string $renamedTo = null): self
    {
        return new self($object, $type, $class, renamedTo: $renamedTo);
    }

    /**
     * CREATE on the schema an object is in that is there already.
     *
     * Renaming a table, building an index on it and giving a column its sequence each put a new name
     * into the schema of that table. It is another question than the CREATE of a statement that creates
     * the table: a bare name lands in the first schema of the search path, while the table is found in
     * whichever schema of the path holds it.
     */
    public static function createOnSchemaOf(string $object, SchemaObjectType $type, ?string $renamedTo = null): self
    {
        return new self($object, $type, PrivilegeClass::Create, onItsSchema: true, renamedTo: $renamedTo);
    }

    /**
     * TRUNCATE on every table a cascading `TRUNCATE` empties beyond the ones it names.
     *
     * No statement says which tables those are, so the requirement stands under the ones it names and
     * carries how far the statement goes.
     */
    public static function truncateOnWhatReferences(TruncateReach $reach): self
    {
        return new self($reach->tables(), SchemaObjectType::Table, PrivilegeClass::Truncate, reach: $reach);
    }

    /** Ownership of every emptied table that has a sequence, for a `TRUNCATE` that starts those over. */
    public static function ownershipOfRestartedSequences(TruncateReach $reach): self
    {
        return new self($reach->tables(), SchemaObjectType::Table, PrivilegeClass::Ownership, reach: $reach);
    }

    /**
     * The right to make another role the owner of an object.
     *
     * It takes more than owning the object, and part of it is asked of the new owner, so the requirement
     * carries that role.
     */
    public static function handOver(string $object, SchemaObjectType $type, string $newOwner): self
    {
        return new self($object, $type, PrivilegeClass::Ownership, newOwner: $newOwner);
    }

    /**
     * Ownership of the object a `CREATE OR REPLACE` puts a new one in the place of.
     *
     * Where there is none, the statement creates the object, and the right to create it is a requirement of
     * its own. So an object that is not there leaves nothing to ask here.
     */
    public static function ofWhatIsReplaced(string $object, SchemaObjectType $type): self
    {
        return new self($object, $type, PrivilegeClass::Ownership, replaces: true);
    }

    /**
     * The right to take the next number of each sequence that fills a column an `INSERT` leaves out.
     *
     * The statement names none of them, so the requirement stands under its table and carries the columns it
     * has a value for, spelled as the catalog spells them.
     *
     * @param  list<string>  $givenColumns
     */
    public static function usageOfDefaults(string $object, SchemaObjectType $type, array $givenColumns): self
    {
        return new self($object, $type, PrivilegeClass::Insert, givenColumns: $givenColumns);
    }

    /**
     * A right on the partitions of a table and on the tables that inherit from it, for a statement that goes on
     * to them. `Create` is about the schemas those are in.
     *
     * The statement names none of them, so the requirement stands under the table it names. The right on that
     * one is a requirement of its own.
     */
    public static function below(string $object, PrivilegeClass $class, DescendantReach $reach): self
    {
        return new self($object, SchemaObjectType::Table, $class, below: $reach);
    }

    /** A right on the database the migrations run in, which creating a publication takes for one. */
    public static function onDatabase(PrivilegeClass $class): self
    {
        return new self(self::DATABASE, SchemaObjectType::Database, $class);
    }

    /**
     * The right to create a schema, under the name of that schema.
     *
     * The right is one on the database. The name is kept because the role that creates a schema owns it, and what
     * a later statement needs in there comes with that. A schema that `AUTHORIZATION` gives to another role is not
     * the creating role's, so it carries the role that statement names, and what a later statement does with it stays
     * in question.
     *
     * @param  string|null  $owner  the role `AUTHORIZATION` names, or null where it names none or a word for the
     *                              running role
     */
    public static function newSchema(string $schema, ?string $owner = null): self
    {
        return new self($schema, SchemaObjectType::Schema, PrivilegeClass::Create, newOwner: $owner, isNew: true);
    }

    /**
     * The right to create an object for the session alone, under the name of that object.
     *
     * The right is one on the database. The name is kept because a later statement can use it, and that one asks
     * for no right then: what a session creates for itself belongs to the role that runs it.
     *
     * @param  bool  $untilCommit  whether the object is gone at the end of its transaction, as `ON COMMIT DROP` says
     */
    public static function temporary(string $object, SchemaObjectType $type, bool $untilCommit = false): self
    {
        return new self($object, $type, PrivilegeClass::Temporary, untilCommit: $untilCommit);
    }

    /**
     * That a statement drops an object of the session in a way that asks for no right, as `DROP TEMPORARY TABLE`
     * does on MySQL.
     *
     * A driver hands it over so that a later statement about a table of that name asks for its rights again.
     * {@see RequiredPrivileges} reads it and never returns it.
     */
    public static function nameLetGo(string $object): self
    {
        return new self($object, SchemaObjectType::Table, PrivilegeClass::Drop, onlyLetsGo: true);
    }

    /**
     * CREATE for a statement that does nothing where an object of the name is there already, and asks for no
     * right then.
     *
     * Few statements with `IF NOT EXISTS` are of that kind. Most ask for the right first and look for the object
     * afterwards.
     */
    public static function ofWhatIsNotThere(string $object, SchemaObjectType $type): self
    {
        return new self($object, $type, PrivilegeClass::Create, unlessThere: true);
    }

    /**
     * The right to maintain a table, for a statement that leaves the table out where the role has none.
     *
     * Nothing is missing then, whatever the role may do with the table. The name is still looked up, and that
     * takes a right on its schema.
     */
    public static function maintainedWhereAllowed(string $table): self
    {
        return new self($table, SchemaObjectType::Table, PrivilegeClass::Maintain, isLeftOut: true);
    }

    /** The right to act as another role, which making it the owner of a new object takes. */
    public static function actingAs(string $role): self
    {
        return new self($role, SchemaObjectType::Role, PrivilegeClass::Ownership);
    }

    /**
     * A requirement nobody could derive.
     *
     * The reason is mandatory and the constructor is the only way to build one without a class, so
     * an unclassifiable statement cannot become a silent absence.
     */
    public static function underivable(string $object, SchemaObjectType $type, string $reason): self
    {
        return new self($object, $type, null, $reason);
    }

    /**
     * The open question of a block of code, a `DO` block on PostgreSQL: what it needs depends on the
     * code it runs.
     *
     * A requirement of its own kind rather than an underivable one with a recognizable name, because
     * it is the one open question a migration can answer: {@see DoBlockPrivilege}
     * puts what it declares in this requirement's place, and nothing else may be replaced that way.
     */
    public static function codeBlock(string $reason): self
    {
        return new self(self::CODE_BLOCK, SchemaObjectType::Routine, null, $reason);
    }

    /** Whether this is the open question of a block of code, the one a migration may answer itself. */
    public function isCodeBlock(): bool
    {
        return ! $this->class instanceof PrivilegeClass && $this->object === self::CODE_BLOCK && $this->objectType === SchemaObjectType::Routine;
    }

    /**
     * Whether the class could be derived — and, for the analyzer, that reading it afterwards is safe.
     *
     * The assertion is the point rather than documentation. Without it every caller had to repeat an
     * `instanceof` the guard already made true, and each repetition carried an `else` that nothing
     * could enter: a branch which cannot be tested, cannot go red, and would silently swallow the
     * requirement a newly added class was created to express.
     *
     * @phpstan-assert-if-true !null $this->class
     */
    public function isDerived(): bool
    {
        return $this->class instanceof PrivilegeClass;
    }

    /** The stable sort key — same capture, same order, byte-identical reports. */
    public function sortKey(): string
    {
        // The underivable marker sorts last by design (`~` is above every letter in ASCII), so a
        // report's unanswered questions collect at the end rather than hiding between two answers.
        return $this->object.'|'.$this->objectType->value.'|'.($this->class instanceof PrivilegeClass ? $this->class->value : '~underivable')
            .($this->onItsSchema ? '|on its schema' : '')
            .($this->reach instanceof TruncateReach ? '|on what is emptied'.($this->reach->cascades ? ' by cascade' : '') : '')
            .($this->newOwner === null ? '' : '|handed to '.$this->newOwner)
            .($this->replaces ? '|where it is replaced' : '')
            .($this->givenColumns === null ? '' : '|on what fills the columns beside '.implode(', ', $this->givenColumns))
            .($this->below instanceof DescendantReach ? '|on '.$this->below->sortKey() : '')
            .($this->unlessThere ? '|unless it is there' : '')
            .($this->isLeftOut ? '|or left out' : '')
            .($this->untilCommit ? '|until the commit' : '')
            .($this->isNew ? '|as a new one' : '');
    }

    /** @return array{object: string, object_type: string, privilege_class: string|null, on_its_schema?: true, reach?: array{with_descendants: list<string>, alone: list<string>, cascades: bool}, new_owner?: string, replaces?: true, given_columns?: list<string>, below?: array{partitions_alone: bool, directly_below?: true, constraint?: string, key_columns?: list<string>, row_trigger?: string}, unless_there?: true, left_out_without?: true, until_commit?: true, is_new?: true, undetermined_reason?: string} */
    public function toArray(): array
    {
        $projection = [
            'object' => $this->object,
            'object_type' => $this->objectType->value,
            'privilege_class' => $this->class?->value,
        ];

        if ($this->onItsSchema) {
            $projection['on_its_schema'] = true;
        }

        if ($this->reach instanceof TruncateReach) {
            $projection['reach'] = $this->reach->toArray();
        }

        if ($this->newOwner !== null) {
            $projection['new_owner'] = $this->newOwner;
        }

        if ($this->replaces) {
            $projection['replaces'] = true;
        }

        if ($this->givenColumns !== null) {
            $projection['given_columns'] = $this->givenColumns;
        }

        if ($this->below instanceof DescendantReach) {
            $projection['below'] = $this->below->toArray();
        }

        if ($this->unlessThere) {
            $projection['unless_there'] = true;
        }

        if ($this->isLeftOut) {
            $projection['left_out_without'] = true;
        }

        if ($this->untilCommit) {
            $projection['until_commit'] = true;
        }

        if ($this->isNew) {
            $projection['is_new'] = true;
        }

        return $this->undeterminedReason === null
            ? $projection
            : [...$projection, 'undetermined_reason' => $this->undeterminedReason];
    }
}
