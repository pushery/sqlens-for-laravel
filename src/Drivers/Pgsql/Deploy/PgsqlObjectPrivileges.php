<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Catalog\Understanding\TopLevelList;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What PostgreSQL asks for a statement about a schema, a sequence, a type or a view, for one that maintains a
 * table, and for an object that belongs to the session alone.
 *
 * - `CREATE SCHEMA` needs `CREATE` on the database, also with `IF NOT EXISTS` for a schema that is there. With
 *   `AUTHORIZATION` it needs the right to act as the role it names. `ALTER SCHEMA … RENAME TO` needs the owner
 *   and `CREATE` on the database, and `OWNER TO` the right to act as the new owner beside both.
 * - `CREATE SEQUENCE`, `CREATE DOMAIN`, an unlogged table and `SELECT … INTO` need `CREATE` on the schema the new
 *   object lands in. `CREATE MATERIALIZED VIEW IF NOT EXISTS` and `CREATE TABLE IF NOT EXISTS … AS` look for the
 *   object first and need nothing where it is there. The others ask for the right first, also with those words.
 * - `ALTER SEQUENCE`, `ALTER VIEW` and `ALTER MATERIALIZED VIEW` need the owner. A new name takes `CREATE` on the
 *   schema beside it, another schema `CREATE` there, and a new owner what it takes for a table.
 * - `ALTER TYPE` and `ALTER DOMAIN` need the owner alone, also for a new name. A change of owner asks nothing
 *   where the type belongs to that role already.
 * - `DROP SEQUENCE`, `DROP TYPE` and `DROP DOMAIN` need the owner of the object or of its schema.
 * - `REFRESH MATERIALIZED VIEW`, `REINDEX` and `CLUSTER` need `MAINTAIN`, which the owner holds and the owner of the
 *   schema does not. An index is maintained with its table. `VACUUM` and `ANALYZE` leave a table out where the role
 *   may not maintain it, and go on.
 * - A temporary table, view or sequence needs `TEMPORARY` on the database.
 * - A rule belongs to its table. A publication needs `CREATE` on the database and the owner of each table it
 *   names.
 * - `COMMENT ON` needs the owner of the object, and of the table for a constraint, a trigger, a policy or a rule.
 *
 * What a form takes beyond that stays unanswered beside it: a sequence tied to a column has to have the owner of
 * the table, a tablespace asks for a right of its own, and a publication for every table asks for a superuser.
 */
final readonly class PgsqlObjectPrivileges
{
    private const string NAME = PgsqlTargetlessPrivileges::NAME;

    /** A name of one part, as a schema, a role or a rule has it. */
    private const string PART = '(?:"(?:[^"]|"")*"|[^\s."(),;]+)';

    /** What stands between the name of a created table and the query that fills it. */
    private const string FILLED = '/^\s*(?:\(\s*'.self::NAME.'(?:\s*,\s*'.self::NAME.')*\s*\)\s*)?(?:USING\s+'.self::PART.'\s+)?'
        .'(?:WITH\s*\([^()]*\)\s*)?(?:TABLESPACE\s+'.self::PART.'\s+)?AS\b/i';

    public function __construct(
        private PgsqlCanonicalization $canonicalization = new PgsqlCanonicalization,
    ) {}

    /**
     * What the statement needs, or null for one that is about none of these.
     *
     * @param  string  $sql  without its comments, the contents of its literals and a semicolon at its end
     * @return list<PrivilegeRequirement>|null
     */
    public function requirementsOf(string $sql): ?array
    {
        return $this->ofSchema($sql)
            ?? $this->ofTemporary($sql)
            ?? $this->ofCreated($sql)
            ?? $this->ofAltered($sql)
            ?? $this->ofDropped($sql)
            ?? $this->ofMaintained($sql)
            ?? $this->ofTableMember($sql)
            ?? $this->ofPublication($sql)
            ?? $this->ofComment($sql);
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofSchema(string $sql): ?array
    {
        if (preg_match('/^CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?((?!AUTHORIZATION\b)'.self::PART.')?\s*(?:\bAUTHORIZATION\s+('.self::PART.')\s*)?(.*)$/isD', $sql, $create) === 1) {
            [, $schema, $owner, $elements] = $create;
            $isItsOwn = $owner === '' || $this->isTheRoleItself($owner);
            // Without a name the schema goes by the name of the role it is for, which a word for the running role
            // does not tell.
            $name = $schema !== '' || $isItsOwn ? $schema : $owner;

            return [
                $name === '' ? PrivilegeRequirement::onDatabase(PrivilegeClass::Create) : PrivilegeRequirement::newSchema($this->canonical($name), $isItsOwn ? null : $owner),
                ...$isItsOwn ? [] : [PrivilegeRequirement::actingAs($owner)],
                ...$elements === '' ? [] : [PrivilegeRequirement::underivable(
                    $this->canonical($schema === '' ? $owner : $schema),
                    SchemaObjectType::Schema,
                    'privilege_requirement_underivable: this CREATE SCHEMA creates further objects in one statement, '
                    .'and what those need was not read. Each of them is asked about as a statement of its own.',
                )],
            ];
        }

        if (preg_match('/^ALTER\s+SCHEMA\s+('.self::PART.')\s+(RENAME|OWNER)\s+TO\s+('.self::PART.')$/isD', $sql, $alter) === 1) {
            $schema = $this->canonical($alter[1]);

            return strcasecmp($alter[2], 'OWNER') === 0
                ? [PrivilegeRequirement::handOver($schema, SchemaObjectType::Schema, $alter[3])]
                : [
                    PrivilegeRequirement::of($schema, SchemaObjectType::Schema, PrivilegeClass::Ownership),
                    PrivilegeRequirement::onDatabase(PrivilegeClass::Create),
                ];
        }

        return null;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofTemporary(string $sql): ?array
    {
        if (preg_match('/^CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?TEMP(?:ORARY)?\s+(?:RECURSIVE\s+)?(TABLE|VIEW|SEQUENCE)\s+(?:IF\s+NOT\s+EXISTS\s+)?('.self::NAME.')(.*)$/isD', $sql, $create) === 1) {
            return [PrivilegeRequirement::temporary(
                $this->canonical($create[2]),
                $this->typeOf($create[1]),
                preg_match('/\bON\s+COMMIT\s+DROP\b/i', $create[3]) === 1,
            )];
        }

        $table = $this->filledBySelect($sql, 'TEMP(?:ORARY)?\s+');

        return $table === null ? null : [PrivilegeRequirement::temporary($table, SchemaObjectType::Table)];
    }

    /**
     * What creates an object in a schema. A plain `CREATE TABLE` is not among it, because its kind stands for the
     * right it needs.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function ofCreated(string $sql): ?array
    {
        if (preg_match('/^CREATE\s+(UNLOGGED\s+)?TABLE\s+(IF\s+NOT\s+EXISTS\s+)?('.self::NAME.')(.*)$/isD', $sql, $create) === 1) {
            $table = $this->canonical($create[3]);

            return match (true) {
                $create[2] !== '' && preg_match(self::FILLED, $create[4]) === 1 => [PrivilegeRequirement::ofWhatIsNotThere($table, SchemaObjectType::Table)],
                $create[1] !== '' => [PrivilegeRequirement::of($table, SchemaObjectType::Table, PrivilegeClass::Create)],
                default => null,
            };
        }

        if (preg_match('/^CREATE\s+MATERIALIZED\s+VIEW\s+IF\s+NOT\s+EXISTS\s+('.self::NAME.')/i', $sql, $view) === 1) {
            return [PrivilegeRequirement::ofWhatIsNotThere($this->canonical($view[1]), SchemaObjectType::MaterializedView)];
        }

        if (preg_match('/^CREATE\s+(?:UNLOGGED\s+)?(SEQUENCE|DOMAIN)\s+(?:IF\s+NOT\s+EXISTS\s+)?('.self::NAME.')(.*)$/isD', $sql, $create) === 1) {
            $type = $this->typeOf($create[1]);
            $name = $this->canonical($create[2]);

            return [
                PrivilegeRequirement::of($name, $type, PrivilegeClass::Create),
                ...$type === SchemaObjectType::Sequence ? $this->tiedToAColumn($name, $create[3]) : [],
            ];
        }

        $table = $this->filledBySelect($sql, '(?:UNLOGGED\s+)?');

        return $table === null ? null : [PrivilegeRequirement::of($table, SchemaObjectType::Table, PrivilegeClass::Create)];
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofAltered(string $sql): ?array
    {
        if (preg_match('/^ALTER\s+(SEQUENCE|(?:MATERIALIZED\s+)?VIEW|TYPE|DOMAIN)\s+(?!ALL\s+IN\s+TABLESPACE\b)(?:IF\s+EXISTS\s+)?('.self::NAME.')\s+(.+)$/isD', $sql, $alter) !== 1) {
            return null;
        }

        $type = $this->typeOf($alter[1]);
        $name = $this->canonical($alter[2]);
        $action = $alter[3];

        // The change of owner stands alone. Whether owning the object comes first depends on its kind, which the
        // question about the change answers, and a requirement for the ownership beside it would read as something
        // else the run does with the object.
        if (preg_match('/^OWNER\s+TO\s+('.self::PART.')$/iD', $action, $owner) === 1) {
            return [PrivilegeRequirement::handOver($name, $type, $owner[1])];
        }

        return [PrivilegeRequirement::of($name, $type, PrivilegeClass::Ownership), ...match (true) {
            preg_match('/^SET\s+SCHEMA\s+('.self::PART.')$/iD', $action, $schema) === 1 => [PrivilegeRequirement::of(
                $this->canonical($schema[1].'.'.$this->unqualified($alter[2])),
                $type,
                PrivilegeClass::Create,
            )],
            $type === SchemaObjectType::Type => $this->beyondTheOwnerOfAType($name, $action),
            preg_match('/^RENAME\s+TO\b\s*(.*)$/isD', $action, $renamed) === 1 => [PrivilegeRequirement::createOnSchemaOf($name, $type, $this->canonical($renamed[1]))],
            $type === SchemaObjectType::Sequence => $this->tiedToAColumn($name, $action),
            preg_match('/^SET\s+TABLESPACE\b/i', $action) === 1 => [$this->inATablespace($name, $type)],
            default => [],
        }];
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofDropped(string $sql): ?array
    {
        if (preg_match('/^DROP\s+(SEQUENCE|TYPE|DOMAIN)\s+(?:IF\s+EXISTS\s+)?(.+?)(?:\s+(?:CASCADE|RESTRICT))?$/isD', $sql, $drop) !== 1) {
            return null;
        }

        $type = $this->typeOf($drop[1]);

        return array_map(
            fn (string $name): PrivilegeRequirement => PrivilegeRequirement::of($this->canonical($name), $type, PrivilegeClass::Drop),
            TopLevelList::split($drop[2], ','),
        );
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofMaintained(string $sql): ?array
    {
        if (preg_match('/^REFRESH\s+MATERIALIZED\s+VIEW\s+(?:CONCURRENTLY\s+)?('.self::NAME.')/i', $sql, $view) === 1) {
            return [PrivilegeRequirement::of($this->canonical($view[1]), SchemaObjectType::MaterializedView, PrivilegeClass::Maintain)];
        }

        if (preg_match('/^REINDEX\s*(\([^()]*\))?\s*(TABLE|INDEX)\s+(?:CONCURRENTLY\s+)?('.self::NAME.')$/isD', $sql, $reindex) === 1) {
            $type = $this->typeOf($reindex[2]);
            $name = $this->canonical($reindex[3]);

            return [
                PrivilegeRequirement::of($name, $type, PrivilegeClass::Maintain),
                ...preg_match('/\bTABLESPACE\b/i', $reindex[1]) === 1 ? [$this->inATablespace($name, $type)] : [],
            ];
        }

        // The older form names the index first. `CLUSTER` alone names no table, and `CLUSTER VERBOSE` neither.
        if (preg_match('/^CLUSTER\b\s*(?:\([^()]*\)\s*)?(?:VERBOSE\b\s*)?+('.self::NAME.')(?:\s+USING\s+'.self::NAME.'|\s+ON\s+('.self::NAME.'))?$/isD', $sql, $cluster) === 1) {
            return [PrivilegeRequirement::of($this->canonical($cluster[2] ?? $cluster[1]), SchemaObjectType::Table, PrivilegeClass::Maintain)];
        }

        if (preg_match('/^(?:VACUUM|ANALY[SZ]E)\b\s*(?:\([^()]*\)\s*)?(?:(?:FULL|FREEZE|VERBOSE|ANALY[SZ]E)\b\s*)*(.*)$/isD', $sql, $kept) === 1) {
            return array_map(
                fn (string $table): PrivilegeRequirement => PrivilegeRequirement::maintainedWhereAllowed($this->canonical(
                    preg_match('/^(?:ONLY\s+)?('.self::NAME.')/i', $table, $named) === 1 ? $named[1] : $table,
                )),
                $kept[1] === '' ? [] : TopLevelList::split($kept[1], ','),
            );
        }

        return null;
    }

    /**
     * What belongs to a table and takes its owner, beside the forms the classifier reads.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function ofTableMember(string $sql): ?array
    {
        return preg_match('/^(?:CREATE\s+(?:OR\s+REPLACE\s+)?RULE\s+'.self::PART.'\s+AS\s+ON\s+\w+\s+TO|(?:ALTER|DROP)\s+RULE\s+(?:IF\s+EXISTS\s+)?'.self::PART.'\s+ON)\s+('.self::NAME.')/i', $sql, $rule) === 1
            ? [PrivilegeRequirement::of($this->canonical($rule[1]), SchemaObjectType::Table, PrivilegeClass::Ownership)]
            : null;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofPublication(string $sql): ?array
    {
        if (preg_match('/^CREATE\s+PUBLICATION\s+'.self::PART.'\s*(?:\bFOR\s+(.*?)\s*)?(?:\bWITH\s*\([^()]*\))?$/isD', $sql, $publication) !== 1) {
            return null;
        }

        $published = $publication[1] ?? '';
        $requirements = [PrivilegeRequirement::onDatabase(PrivilegeClass::Create)];

        foreach ($published === '' ? [] : TopLevelList::split($published, ',') as $object) {
            if (preg_match('/^(?:ALL\s|TABLES\s+IN\s+SCHEMA\s)/i', $object) === 1) {
                return [...$requirements, PrivilegeRequirement::underivable(
                    PrivilegeRequirement::DATABASE,
                    SchemaObjectType::Database,
                    'privilege_requirement_underivable: a publication for every table or for the tables of a schema takes '
                    .'a superuser, and whether the role is one was not asked.',
                )];
            }

            $table = (string) preg_replace('/^(?:TABLE\s+)?(?:ONLY\s+)?/i', '', $object);
            $requirements[] = PrivilegeRequirement::of(
                $this->canonical(preg_match('/^'.self::NAME.'/', $table, $named) === 1 ? $named[0] : $table),
                SchemaObjectType::Table,
                PrivilegeClass::Ownership,
            );
        }

        return $requirements;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofComment(string $sql): ?array
    {
        if (preg_match('/^COMMENT\s+ON\s+(SCHEMA|(?:MATERIALIZED\s+)?VIEW|SEQUENCE|INDEX|TYPE|DOMAIN)\s+('.self::NAME.')\s+IS\b/i', $sql, $comment) === 1) {
            return [PrivilegeRequirement::of($this->canonical($comment[2]), $this->typeOf($comment[1]), PrivilegeClass::Ownership)];
        }

        if (preg_match('/^COMMENT\s+ON\s+(?:CONSTRAINT|TRIGGER|POLICY|RULE)\s+'.self::PART.'\s+ON\s+(DOMAIN\s+)?('.self::NAME.')\s+IS\b/i', $sql, $comment) === 1) {
            return [PrivilegeRequirement::of(
                $this->canonical($comment[2]),
                $comment[1] === '' ? SchemaObjectType::Table : SchemaObjectType::Type,
                PrivilegeClass::Ownership,
            )];
        }

        return null;
    }

    /**
     * The table a `SELECT … INTO` creates, or null for any other statement. One that takes a row lock or calls a
     * function that reaches past a read stays with the reading of a plain `SELECT`, which leaves it open.
     *
     * @param  string  $kind  the words between `INTO` and the name, as a pattern
     */
    private function filledBySelect(string $sql, string $kind): ?string
    {
        return preg_match('/^SELECT\b(?:[^"]|"(?:[^"]|"")*")*?\bINTO\s+'.$kind.'(?:TABLE\s+)?('.self::NAME.')/i', $sql, $select) === 1
            && preg_match('/'.PgsqlTargetlessPrivileges::PAST_A_READ.'/i', $sql) !== 1
                ? $this->canonical($select[1])
                : null;
    }

    /**
     * What stays open where a sequence is tied to a column: the server wants both to have one owner, and which
     * role that is was not asked.
     *
     * @return list<PrivilegeRequirement>
     */
    private function tiedToAColumn(string $sequence, string $options): array
    {
        return preg_match('/\bOWNED\s+BY\s+(?!NONE\b)/i', $options) === 1
            ? [PrivilegeRequirement::underivable(
                $sequence,
                SchemaObjectType::Sequence,
                'privilege_requirement_underivable: OWNED BY ties the sequence to a column, and PostgreSQL refuses that '
                .'unless the sequence and the table belong to one role. Whether they do was not asked.',
            )]
            : [];
    }

    /**
     * What the change of a type takes beyond its owner, for the two forms that may take more.
     *
     * @return list<PrivilegeRequirement>
     */
    private function beyondTheOwnerOfAType(string $type, string $action): array
    {
        return preg_match('/^(?:SET\s*\(|\w+\s+ATTRIBUTE\b.*\bCASCADE$)/isD', $action) === 1
            ? [PrivilegeRequirement::underivable(
                $type,
                SchemaObjectType::Type,
                'privilege_requirement_underivable: this change of the type may need more than its owner. Some of the '
                .'properties SET names take a superuser, and with CASCADE an attribute changes in every table of that '
                .'type as well. Whether the role has that was not asked.',
            )]
            : [];
    }

    /** What stays open where something moves to a tablespace. */
    private function inATablespace(string $object, SchemaObjectType $type): PrivilegeRequirement
    {
        return PrivilegeRequirement::underivable(
            $object,
            $type,
            'privilege_requirement_underivable: a tablespace other than the one of the database takes CREATE on it, and '
            .'whether the role has that was not asked.',
        );
    }

    /** Whether the word is one for the role that runs the statement. A role of that name has to be quoted. */
    private function isTheRoleItself(string $role): bool
    {
        return preg_match('/^(?:CURRENT_USER|CURRENT_ROLE|SESSION_USER)$/iD', $role) === 1;
    }

    private function typeOf(string $word): SchemaObjectType
    {
        return match (strtoupper((string) preg_replace('/\s+/', ' ', $word))) {
            'SCHEMA' => SchemaObjectType::Schema,
            'TABLE' => SchemaObjectType::Table,
            'VIEW' => SchemaObjectType::View,
            'MATERIALIZED VIEW' => SchemaObjectType::MaterializedView,
            'SEQUENCE' => SchemaObjectType::Sequence,
            'INDEX' => SchemaObjectType::Index,
            default => SchemaObjectType::Type,
        };
    }

    /**
     * The name as a target of a statement carries it, so that one object is asked about under one name. A name
     * with more parts than a schema and an object stays as written, for the server to judge.
     */
    private function canonical(string $name): string
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        return $identifier instanceof Identifier ? $identifier->canonical() : $name;
    }

    /** The last part of a name, without the ones that qualify it. */
    private function unqualified(string $name): string
    {
        return (string) preg_replace('/^(?:'.self::PART.'\s*\.\s*)+/', '', $name);
    }
}
