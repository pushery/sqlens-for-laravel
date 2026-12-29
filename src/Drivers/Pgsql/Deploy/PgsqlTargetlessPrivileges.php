<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StringLiteralMask;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Deploy\RequiredPrivileges;
use Pushery\SQLens\Deploy\TargetlessPrivileges;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What PostgreSQL asks of the migration role for the statements its classifier keeps without a
 * target.
 *
 * - A session setting needs nothing when it sets a parameter whose `context` in `pg_settings` is
 *   `user`: any role may set it for its own session or transaction. `SET ROLE` needs a membership,
 *   `SET SESSION AUTHORIZATION` and a parameter of the `superuser` context need more than a session
 *   has, and a parameter this list does not name stays unanswered rather than assumed harmless.
 * - A `RESET` needs nothing to put back every parameter the session set, the role it took on or the
 *   authorization it switched to: each returns to what the session started with, which any role
 *   may. For one parameter it asks what a `SET` of that parameter asks.
 * - `COMMENT ON TABLE` and `COMMENT ON COLUMN` need ownership of the table. Laravel writes one beside
 *   every `->change()`, next to the `ALTER TABLE` that needs the same ownership. `COMMENT ON FUNCTION`,
 *   `PROCEDURE`, `ROUTINE` and `AGGREGATE` need that of the routine.
 * - `CREATE POLICY`, `ALTER POLICY` and `DROP POLICY` need ownership of the table they name.
 * - `ALTER INDEX` needs ownership of the index, which belongs to the owner of its table. The same
 *   answer covers `SET TABLESPACE`, `SET (…)`, the statistics of a column and `ATTACH PARTITION`.
 *   `RENAME TO`, which Laravel's `renameIndex()` writes, puts a new name into the schema of the index
 *   and needs `CREATE` on it as well. `ALTER INDEX ALL IN TABLESPACE` names no index and stays
 *   unanswered.
 * - `CREATE FUNCTION`, `CREATE PROCEDURE`, `CREATE AGGREGATE`, `CREATE VIEW`, `CREATE MATERIALIZED VIEW` and
 *   `CREATE TYPE` need `CREATE` on the schema the object lands in. With `OR REPLACE`, a routine or a view that is
 *   there already needs its ownership as well. A routine is told from its namesakes by its argument
 *   types, so one whose list holds a type this reading does not follow, `orders.id%TYPE` for one, is
 *   asked for `CREATE` alone.
 * - `CREATE TRIGGER` needs the `TRIGGER` privilege on the table it is put on, which the table's owner
 *   holds and another role can be given. `DROP TRIGGER` needs ownership of that table, and so does the
 *   `RENAME TO` of an `ALTER TRIGGER`.
 * - `DROP FUNCTION`, `DROP PROCEDURE` and `DROP ROUTINE` need ownership of each routine they name, with
 *   its argument types where the statement gives them, or of the schema it is in. `DROP VIEW` and
 *   `DROP MATERIALIZED VIEW` need the same for each view.
 * - `ALTER FUNCTION`, `ALTER PROCEDURE` and `ALTER ROUTINE` need ownership of the routine in every form.
 *   `RENAME TO` puts a new name into its schema and needs `CREATE` on it as well, and `SET SCHEMA` needs
 *   `CREATE` on the schema the routine moves to. `OWNER TO` needs the right to take on the new owner with
 *   `SET ROLE`, and the new owner needs `CREATE` on the schema the routine is in. `LEAKPROOF` and
 *   `SUPPORT` need a superuser, and a parameter that not every role may set needs one or `SET` on it. For
 *   these, and for a parameter `USER_PARAMETERS` does not list, the owner is asked and the rest stays
 *   unanswered.
 * - A plain `SELECT` reads and changes no structure, so it needs nothing this check asks about:
 *   Laravel writes one into the capture of a migration that reads rows, chunks through them or
 *   looks a routine up. A `SELECT` that takes a row lock, or calls a function that writes a sequence
 *   or reaches outside the database, stays unanswered. One that creates a table with `INTO` and does
 *   neither of those is answered by {@see PgsqlObjectPrivileges}.
 * - `CREATE EXTENSION` is asked of the database: a trusted extension needs `CREATE` on it, any other
 *   one a superuser, and one that is installed already needs nothing.
 * - `GRANT` and `REVOKE` stay unanswered: ownership of the object or the grant option on it lets a
 *   role run them, and which of the two the role holds is not a question this check asks.
 * - A `DO` block stays unanswered, with what to do about it: what it needs depends on the code it
 *   runs, which no reading of the statement can tell. Its migration can answer it with
 *   `#[DoBlockPrivilege]`, which {@see RequiredPrivileges} puts in its place.
 *
 * {@see PgsqlObjectPrivileges} knows the statements about a schema, a sequence and a type, and the ones whose
 * object belongs to the session alone.
 */
final readonly class PgsqlTargetlessPrivileges implements TargetlessPrivileges
{
    /**
     * Parameters of the `user` context a migration has a reason to set, as PostgreSQL folds their
     * names. Any role may set each of them for its own session or transaction.
     */
    private const array USER_PARAMETERS = [
        'application_name', 'check_function_bodies', 'client_encoding', 'client_min_messages',
        'constraint_exclusion', 'datestyle', 'default_statistics_target', 'default_transaction_isolation',
        'default_transaction_read_only', 'hash_mem_multiplier', 'idle_in_transaction_session_timeout',
        'idle_session_timeout', 'intervalstyle', 'jit', 'lock_timeout', 'maintenance_work_mem',
        'max_parallel_maintenance_workers', 'max_parallel_workers_per_gather', 'row_security',
        'search_path', 'statement_timeout', 'synchronous_commit', 'temp_buffers', 'timezone',
        'transaction_timeout', 'work_mem',
    ];

    /** A name, quoted or bare, with the parts that qualify it. */
    public const string NAME = '(?:"(?:[^"]|"")*"|[^\s."(),;]+)(?:\s*\.\s*(?:"(?:[^"]|"")*"|[^\s."(),;]+))*';

    /** The argument list of a routine, whose types may hold parentheses and quoted names of their own. */
    private const string ARGUMENTS = '(?<arguments>\((?:[^()"]++|"(?:[^"]|"")*"|(?&arguments))*\))';

    /** A word in the declaration of an argument, quoted or bare. */
    private const string WORD = '(?:"(?:[^"]|"")*"|[a-z_\x80-\xff][\w$\x80-\xff]*+)';

    /** How an argument is passed. */
    private const string MODE = '(?:IN\s+OUT|INOUT|IN|OUT|VARIADIC)';

    /** A type whose name is more than one word. */
    private const string LONG_TYPE = '(?:DOUBLE\s+PRECISION|(?:CHARACTER|CHAR|NCHAR|BIT)\s+VARYING'
        .'|NATIONAL\s+CHAR(?:ACTER)?(?:\s+VARYING)?'
        .'|TIME(?:STAMP)?(?:\s*\(\s*\d+\s*\))?\s+WITH(?:OUT)?\s+TIME\s+ZONE)';

    /**
     * One argument of a routine, once the comments are gone and the literals are blanked: how it is passed, its
     * name, its type and its default. A dollar-quoted string can end the list early, so a default with one is
     * left out.
     */
    private const string ARGUMENT = '/^(?:(?<before>'.self::MODE.')\s+)?'
        .'(?:(?!(?:'.self::MODE.'|'.self::LONG_TYPE.'|INTERVAL|SETOF)\b)'.self::WORD.'\s+(?:(?<behind>'.self::MODE.')\s+)?)?'
        .'(?<type>(?:'.self::LONG_TYPE.'|(?!(?:'.self::MODE.'|ARRAY|DEFAULT|SETOF)\b)'.self::WORD.'(?:\s*\.\s*'.self::WORD.')*)'
        .'(?:\s*\([^()"]*\))?(?:\s*\[\s*\d*\s*\])*)'
        .'\s*(?:(?:\bDEFAULT\b|=)[^$]*)?$/isD';

    /** What a `SELECT` can hold that takes a row lock, writes a sequence or reaches outside the database, as a pattern. */
    public const string PAST_A_READ = '\bFOR\s+(?:NO\s+KEY\s+)?UPDATE\b|\bFOR\s+(?:KEY\s+)?SHARE\b'
        .'|\b(?:setval|nextval|lo_\w+|pg_read_\w+|pg_ls_\w+|pg_file_\w+|dblink\w*|pg_terminate_backend'
        .'|pg_cancel_backend|pg_reload_conf|pg_switch_wal|pg_create_\w+|pg_drop_\w+)\s*\(';

    /** One value of a parameter or of an attribute, once the literals of the statement are blanked. */
    private const string VALUE = '(?:E?\'\'|"(?:[^"]|"")*"|[+-]?[\w.]++)';

    public function __construct(
        private PgsqlCanonicalization $canonicalization = new PgsqlCanonicalization,
    ) {}

    public function requirementsOf(CapturedStatement $statement): ?array
    {
        $sql = $statement->judgedSql() ?? $statement->rawSql;

        // Before the kind, because a `DO` block has none: the classifier keeps it unrecognized on
        // purpose, so that no rule takes code it cannot read for a statement that changes nothing.
        if (preg_match('/^DO\b/i', $sql) === 1) {
            return [PrivilegeRequirement::codeBlock(
                'privilege_requirement_underivable: a DO block runs code, and what the role must be '
                .'allowed to do depends on what that code does, which reading the statement cannot '
                .'tell. Name each right it needs with #[DoBlockPrivilege] on its migration, and the '
                .'check asks about those instead; a deploy that may go on without the answer waives '
                .'privilege_check_incomplete with --allow-undetermined or '
                .'sqlens.deploy.predeploy.allow_undetermined.',
            )];
        }

        if ($this->isPlainRead($sql)) {
            return [];
        }

        return match ($statement->statementKind) {
            StatementKind::SessionSetting => $this->sessionSetting($sql),
            StatementKind::DdlOther => $this->otherDdl($sql),
            default => null,
        };
    }

    /** @return list<PrivilegeRequirement>|null */
    private function sessionSetting(string $sql): ?array
    {
        if (preg_match('/^RESET\b\s*(.*?)\s*;?$/isD', $sql, $reset) === 1) {
            return $this->reset($reset[1]);
        }

        $setting = (string) preg_replace('/^SET\s+(?:(?:SESSION|LOCAL)\s+)?/i', '', $sql);

        // A role and an authorization are a change of identity, which a session cannot grant itself.
        if (preg_match('/^(?:ROLE|SESSION\s+AUTHORIZATION|AUTHORIZATION)\b/i', $setting) === 1) {
            return null;
        }

        // The modes of a transaction, the timing of its constraints and the time zone are any role's.
        if (preg_match('/^(?:TRANSACTION|CONSTRAINTS|CHARACTERISTICS\s+AS\s+TRANSACTION|TIME\s+ZONE)\b/i', $setting) === 1) {
            return [];
        }

        if (preg_match('/^("?)([A-Za-z_][A-Za-z0-9_]*)\1\s*(?:=|\bTO\b)/i', $setting, $parameter) !== 1) {
            return null;
        }

        return in_array(strtolower($parameter[2]), self::USER_PARAMETERS, true) ? [] : null;
    }

    /**
     * What a `RESET` of the given setting asks. `RESET ALL` puts back only what the session itself
     * set, and `RESET ROLE` and `RESET SESSION AUTHORIZATION` return to the identity it logged in
     * with, so none of them needs a right. A parameter is answered as its `SET` is, and a name the
     * list does not know stays unanswered.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function reset(string $setting): ?array
    {
        if (preg_match('/^(?:ALL|ROLE|SESSION\s+AUTHORIZATION|TIME\s+ZONE|TRANSACTION\s+ISOLATION\s+LEVEL)$/iD', $setting) === 1) {
            return [];
        }

        if (preg_match('/^("?)([A-Za-z_][A-Za-z0-9_]*)\1$/D', $setting, $parameter) !== 1) {
            return null;
        }

        return in_array(strtolower($parameter[2]), self::USER_PARAMETERS, true) ? [] : null;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function otherDdl(string $sql): ?array
    {
        if (preg_match('/^COMMENT\s+ON\s+TABLE\s+('.self::NAME.')\s+IS\b/i', $sql, $comment) === 1) {
            return $this->ownershipOf($comment[1]);
        }

        // The last part names the column, and what stands before it names the table.
        if (preg_match('/^COMMENT\s+ON\s+COLUMN\s+('.self::NAME.')\s+IS\b/i', $sql, $comment) === 1) {
            return $this->ownershipOf($this->withoutLastPart($comment[1]));
        }

        if (preg_match('/^COMMENT\s+ON\s+(?:FUNCTION|PROCEDURE|ROUTINE|AGGREGATE)\s+('.self::NAME.')\s*(?:'.self::ARGUMENTS.')?\s+IS\b/i', $sql, $comment) === 1) {
            return $this->ownershipOfRoutine($comment[1], $comment['arguments'] ?? '');
        }

        if (preg_match('/^(?:CREATE|ALTER|DROP)\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"(?:[^"]|"")*"|[^\s"]+)\s+ON\s+('.self::NAME.')/i', $sql, $policy) === 1) {
            return $this->ownershipOf($policy[1]);
        }

        if (preg_match('/^ALTER\s+INDEX\s+(?!ALL\s+IN\s+TABLESPACE\b)(?:IF\s+EXISTS\s+)?('.self::NAME.')\s+(RENAME\s+TO\b)?/i', $sql, $index) === 1) {
            return $this->alterationOfIndex($index[1], isset($index[2]));
        }

        // A routine, a view or a type lands in a schema, and creating one needs CREATE on it. An
        // argument list or a column list ends the name, since a name holds no parenthesis.
        if (preg_match('/^CREATE\s+(OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE|AGGREGATE)\s+('.self::NAME.')(.*)$/isD', $sql, $routine) === 1) {
            return $this->creationOfRoutine($routine[2], $routine[3], $routine[1] !== '');
        }

        if (preg_match('/^CREATE\s+(OR\s+REPLACE\s+)?(?:RECURSIVE\s+)?VIEW\s+('.self::NAME.')/i', $sql, $view) === 1) {
            return $this->creationOf($view[2], SchemaObjectType::View, $view[1] !== '');
        }

        if (preg_match('/^CREATE\s+MATERIALIZED\s+VIEW\s+('.self::NAME.')/i', $sql, $view) === 1) {
            return $this->creationOf($view[1], SchemaObjectType::MaterializedView);
        }

        if (preg_match('/^CREATE\s+TYPE\s+('.self::NAME.')/i', $sql, $type) === 1) {
            return $this->creationOf($type[1], SchemaObjectType::Type);
        }

        // The events and their columns stand between the trigger's name and the table, and the
        // first `ON` after the name is the one that names the table. A name in quotes is passed over
        // whole, because a column may be called "x on y".
        if (preg_match('/^CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\s+(?:"(?:[^"]|"")*"|[^\s"]+)\s+(?:[^"]|"(?:[^"]|"")*")*?\bON\s+('.self::NAME.')/is', $sql, $trigger) === 1) {
            return $this->onTable($trigger[1], PrivilegeClass::Trigger);
        }

        if (preg_match('/^DROP\s+TRIGGER\s+(?:IF\s+EXISTS\s+)?(?:"(?:[^"]|"")*"|[^\s"]+)\s+ON\s+('.self::NAME.')/i', $sql, $trigger) === 1) {
            return $this->ownershipOf($trigger[1]);
        }

        // A rename takes the owner of the table. PostgreSQL asks nothing about the partitions of it.
        if (preg_match('/^ALTER\s+TRIGGER\s+(?:"(?:[^"]|"")*"|[^\s"]+)\s+ON\s+('.self::NAME.')\s+RENAME\s+TO\b/i', $sql, $trigger) === 1) {
            return $this->ownershipOf($trigger[1]);
        }

        if (preg_match('/^DROP\s+(?:FUNCTION|PROCEDURE|ROUTINE)\s+(?:IF\s+EXISTS\s+)?(.+?)\s*(?:\b(?:CASCADE|RESTRICT)\b\s*)?;?$/isD', $sql, $routines) === 1) {
            return $this->dropOf($routines[1], SchemaObjectType::Routine);
        }

        if (preg_match('/^DROP\s+(MATERIALIZED\s+)?VIEW\s+(?:IF\s+EXISTS\s+)?(.+?)\s*(?:\b(?:CASCADE|RESTRICT)\b\s*)?;?$/isD', $sql, $views) === 1) {
            return $this->dropOf($views[2], $views[1] === '' ? SchemaObjectType::View : SchemaObjectType::MaterializedView);
        }

        if (preg_match('/^ALTER\s+(?:FUNCTION|PROCEDURE|ROUTINE)\s+(.+?)\s*;?$/isD', $sql, $alteration) === 1) {
            return $this->alterationOfRoutine($alteration[1]);
        }

        if (preg_match('/^CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?("(?:[^"]|"")*"|[^\s"(),;]+)/i', $sql, $extension) === 1) {
            return $this->creationOf($extension[1], SchemaObjectType::Extension);
        }

        if (preg_match('/^(?:GRANT|REVOKE)\b/i', $sql) === 1) {
            return [PrivilegeRequirement::underivable(
                '(unresolved)',
                SchemaObjectType::Table,
                'privilege_requirement_underivable: a GRANT or REVOKE may be run by the owner of its object '
                .'or by a role that holds the grant option on it, and which of the two the role is was not '
                .'asked, so whether it may run the statement is not answered here.',
            )];
        }

        return null;
    }

    /**
     * Whether the statement only reads: a `SELECT` without `INTO`, without a row lock and without a call
     * that writes a sequence or reaches outside the database. A quoted string that happens to hold one
     * of those words leaves the statement unanswered, which is the side that holds a deploy rather than
     * waving one through.
     */
    private function isPlainRead(string $sql): bool
    {
        if (preg_match('/^\(*\s*SELECT\b/i', $sql) !== 1) {
            return false;
        }

        return preg_match('/\bINTO\b|'.self::PAST_A_READ.'/i', $sql) !== 1;
    }

    /**
     * The right to drop each routine or view of the list, a routine with its argument types where the
     * statement gives them, so an overloaded name asks about the one it drops. A list that cannot be split
     * into names stays unanswered.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function dropOf(string $list, SchemaObjectType $type): ?array
    {
        $requirements = [];

        foreach ($this->topLevelParts($list) as $part) {
            if (preg_match('/^('.self::NAME.')\s*(\(.*\))?$/sD', trim($part), $object) !== 1) {
                return null;
            }

            $identifier = Identifier::parse($object[1], $this->canonicalization);

            if (! $identifier instanceof Identifier) {
                return null;
            }

            $requirements[] = PrivilegeRequirement::of(
                $identifier->canonical().$this->signature($object[2] ?? ''),
                $type,
                PrivilegeClass::Drop,
            );
        }

        return $requirements === [] ? null : $requirements;
    }

    /**
     * The argument list a routine is asked about with: its types alone, or the list as the statement writes it
     * where this reading does not follow it. Empty where the statement gives none.
     */
    private function signature(string $list): string
    {
        return $list === '' ? '' : $this->argumentTypes($list) ?? $this->arguments($list);
    }

    /**
     * The argument types that tell a routine from its namesakes, in parentheses, or null where an argument is
     * written in a form this reading does not follow.
     *
     * To the server those are the types of what goes into the routine. The name of an argument, its default
     * and one that only comes out are no part of them, so `(p_id uuid DEFAULT NULL, OUT total bigint)` is
     * `(uuid)`.
     */
    private function argumentTypes(string $list): ?string
    {
        $types = [];
        $arguments = trim(substr($list, 1, -1));

        foreach ($arguments === '' ? [] : $this->topLevelParts($arguments) as $argument) {
            if (preg_match(self::ARGUMENT, trim($argument), $parts) !== 1) {
                return null;
            }

            if (strcasecmp($parts['before'].$parts['behind'], 'OUT') !== 0) {
                $types[] = $parts['type'];
            }
        }

        return $this->arguments('('.implode(', ', $types).')');
    }

    /**
     * An argument list with one blank between two words, none inside a parenthesis and every bare word in
     * lower case, as the server folds it, so that a routine is asked about under one name. A name in quotes
     * stays as it is.
     */
    private function arguments(string $list): string
    {
        $quoted = '"(?:[^"]|"")*"(*SKIP)(*FAIL)|';
        $spaced = (string) preg_replace(['/'.$quoted.'\s+/', '/'.$quoted.'(?<=\() | (?=\))/'], [' ', ''], $list);

        return (string) preg_replace_callback('/'.$quoted.'[A-Z]++/', static fn (array $word): string => strtolower($word[0]), $spaced);
    }

    /**
     * What the statement needs that changes a routine, read from the routine's name on.
     *
     * Its owner in every form. An action that needs more than the owner, or that no form here names,
     * leaves an open question beside that one: a role that does not own the routine is told so, and one
     * that owns it is not certified for the rest.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function alterationOfRoutine(string $alteration): ?array
    {
        // The value of a parameter is data, and a word inside one is no action.
        $sql = StringLiteralMask::forDriver($this->canonicalization)->apply($alteration);

        if (preg_match('/^('.self::NAME.')(?:\s*'.self::ARGUMENTS.'\s*|\s+)(.+)$/isD', $sql, $parts) !== 1) {
            return null;
        }

        $identifier = Identifier::parse($parts[1], $this->canonicalization);

        if (! $identifier instanceof Identifier) {
            return null;
        }

        $arguments = $this->signature($parts[2]);
        $routine = $identifier->canonical().$arguments;
        $owned = PrivilegeRequirement::of($routine, SchemaObjectType::Routine, PrivilegeClass::Ownership);

        if (preg_match('/^RENAME\s+TO\b/i', $parts[3]) === 1) {
            return [$owned, PrivilegeRequirement::createOnSchemaOf($routine, SchemaObjectType::Routine)];
        }

        // With a string literal in place of the name it sets the search path the routine runs with.
        if (preg_match('/^SET\s+SCHEMA\s+(?!E?\')('.self::NAME.')$/iD', $parts[3], $schema) === 1) {
            return [$owned, PrivilegeRequirement::of(
                $schema[1].'.'.$identifier->name->canonical.$arguments,
                SchemaObjectType::Routine,
                PrivilegeClass::Create,
            )];
        }

        // The owner is part of this question. PostgreSQL asks for none where the routine is the new owner's already.
        if (preg_match('/^OWNER\s+TO\s+('.self::NAME.')$/iD', $parts[3], $owner) === 1) {
            return [PrivilegeRequirement::handOver($routine, SchemaObjectType::Routine, $owner[1])];
        }

        if ($this->needsTheOwnerAlone($parts[3])) {
            return [$owned];
        }

        return [$owned, PrivilegeRequirement::underivable(
            $routine,
            SchemaObjectType::Routine,
            'privilege_requirement_underivable: this statement may need more than the owner of the routine. '
            .'LEAKPROOF and SUPPORT need a superuser, and a parameter that not every role may set needs one or '
            .'the SET privilege on it. Whether the role has that was not asked.',
        )];
    }

    /**
     * Whether each action of the list is one that the owner of a routine takes without a further right.
     *
     * The whole list has to consist of them, because PostgreSQL refuses the statement at the first action
     * the role may not take.
     */
    private function needsTheOwnerAlone(string $actions): bool
    {
        $parameter = '"?(?:'.implode('|', self::USER_PARAMETERS).')\b"?';

        return preg_match(
            '/^(?:(?:CALLED\s+ON\s+NULL\s+INPUT|RETURNS\s+NULL\s+ON\s+NULL\s+INPUT|STRICT|IMMUTABLE|STABLE|VOLATILE'
            .'|NOT\s+LEAKPROOF|(?:EXTERNAL\s+)?SECURITY\s+(?:DEFINER|INVOKER)|PARALLEL\s+(?:SAFE|RESTRICTED|UNSAFE)'
            .'|(?:COST|ROWS)\s+'.self::VALUE
            .'|SET\s+'.$parameter.'\s*(?:=|\bTO\b)\s*'.self::VALUE.'(?:\s*,\s*'.self::VALUE.')*'
            .'|SET\s+'.$parameter.'\s+FROM\s+CURRENT|SET\s+TIME\s+ZONE\s+'.self::VALUE
            .'|RESET\s+(?:ALL|TIME\s+ZONE|'.$parameter.')'
            .'|(?:NO\s+)?DEPENDS\s+ON\s+EXTENSION\s+'.self::VALUE.'|RESTRICT)(?:\s+|$))+$/iD',
            $actions,
        ) === 1;
    }

    /**
     * The parts of a list split at each comma outside parentheses, brackets and quotes, so the comma of a type
     * such as `numeric(10,2)` stays inside its routine, and the one of `ARRAY[1, 2]` inside its default.
     *
     * @return list<string>
     */
    private function topLevelParts(string $list): array
    {
        $parts = [];
        $current = '';
        $depth = 0;
        $quoted = false;

        foreach (mb_str_split($list) as $character) {
            if ($character === '"') {
                $quoted = ! $quoted;
            } elseif (! $quoted && in_array($character, ['(', '['], true)) {
                $depth++;
            } elseif (! $quoted && in_array($character, [')', ']'], true)) {
                $depth--;
            } elseif (! $quoted && $depth === 0 && $character === ',') {
                $parts[] = $current;
                $current = '';

                continue;
            }

            $current .= $character;
        }

        $parts[] = $current;

        return $parts;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ownershipOf(?string $table): ?array
    {
        return $this->onTable($table, PrivilegeClass::Ownership);
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ownershipOfRoutine(string $name, string $arguments): ?array
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        return $identifier instanceof Identifier
            ? [PrivilegeRequirement::of($identifier->canonical().$this->signature($arguments), SchemaObjectType::Routine, PrivilegeClass::Ownership)]
            : null;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function alterationOfIndex(string $index, bool $renamed): ?array
    {
        $identifier = Identifier::parse($index, $this->canonicalization);

        return $identifier instanceof Identifier
            ? [
                PrivilegeRequirement::of($identifier->canonical(), SchemaObjectType::Index, PrivilegeClass::Ownership),
                ...$renamed ? [PrivilegeRequirement::createOnSchemaOf($identifier->canonical(), SchemaObjectType::Index)] : [],
            ]
            : null;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function onTable(?string $table, PrivilegeClass $class): ?array
    {
        $identifier = $table === null ? null : Identifier::parse($table, $this->canonicalization);

        return $identifier instanceof Identifier
            ? [PrivilegeRequirement::of($identifier->canonical(), SchemaObjectType::Table, $class)]
            : null;
    }

    /** @return list<PrivilegeRequirement>|null */
    private function creationOf(string $name, SchemaObjectType $type, bool $replaces = false): ?array
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        return $identifier instanceof Identifier ? $this->created($identifier->canonical(), $type, $replaces) : null;
    }

    /**
     * What the creation of a routine needs, read from what follows its name.
     *
     * A name can belong to several routines, and the argument types say which of them the statement replaces.
     * Where they cannot be read, nothing says so, and the statement is asked for CREATE alone.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function creationOfRoutine(string $name, string $declaration, bool $replaces): ?array
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        if (! $identifier instanceof Identifier) {
            return null;
        }

        // A default is data, and a parenthesis or a comma inside one ends nothing.
        $masked = StringLiteralMask::forDriver($this->canonicalization)->apply($declaration);
        $types = preg_match('/^\s*'.self::ARGUMENTS.'/', $masked, $list) === 1 ? $this->argumentTypes($list['arguments']) : null;

        return $types === null
            ? $this->created($identifier->canonical(), SchemaObjectType::Routine, false)
            : $this->created($identifier->canonical().$types, SchemaObjectType::Routine, $replaces);
    }

    /**
     * CREATE where the object lands and, for a statement that may replace one, the ownership of what it replaces.
     *
     * @return list<PrivilegeRequirement>
     */
    private function created(string $object, SchemaObjectType $type, bool $replaces): array
    {
        return [
            PrivilegeRequirement::of($object, $type, PrivilegeClass::Create),
            ...$replaces ? [PrivilegeRequirement::ofWhatIsReplaced($object, $type)] : [],
        ];
    }

    /** A qualified name without its last part, or null for a name that has only one. */
    private function withoutLastPart(string $name): ?string
    {
        preg_match_all('/"(?:[^"]|"")*"|[^\s."]+/', $name, $parts);

        return count($parts[0]) > 1 ? implode('.', array_slice($parts[0], 0, -1)) : null;
    }
}
