<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Deploy\PendingWork;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Deploy\RequiredPrivileges;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What the pending statements do in a schema the run has to itself, and what they do after an object was given away.
 *
 * A role that creates a schema owns it, so it may create there and change what it put there. No catalog holds such a
 * schema at the time of the check, and a question about it would end in an error. The same goes for `pg_temp`, the
 * schema of the session: what is in it belongs to the role that runs the statement, and creating something there takes
 * the right to create temporary objects.
 *
 * Every question to the server is answered as things stand before the run. A statement that gives an object to another
 * role than the one the migrations run as, with `OWNER TO` or with `AUTHORIZATION`, changes that for the statements
 * after it. Which of them meet the change is not told from the names they write, because an index, the default of a
 * column and a name without its schema all reach an object whose full name they do not carry. So one open question
 * stands for each object that is given away where the run goes on in one of these ways:
 *
 * - The hand-over is one the check answered all along, `ALTER TABLE … OWNER TO` or the `OWNER TO` of a routine, and a
 *   later statement is one {@see PgsqlFurtherPrivileges::leavesTheRunOpenAfterAHandOver()} names. Any other later
 *   statement is asked as before, one requirement at a time, which is a limit the rule page names.
 * - A schema is given away, and a later statement needs a right of any kind.
 * - A sequence, a view, a materialized view or a type is given away, and a later statement that needs a right is
 *   anything but a change of owner of an object whose name ends otherwise.
 *
 * What stands before a hand-over is asked about as it is. A new schema that is given away after everything else is the
 * run's own until then, and otherwise stays in question with everything in it. An object of a new schema that is handed
 * over stays in question by itself. What the run gives to the migration role, it keeps. A hand-over of something that
 * the server does not have and no statement of the run creates is left open as well.
 *
 * That nothing comes after a hand-over is read from the absence of statements, which says something only where every
 * pending migration was captured. Where one was not, it may run after any hand-over, so a schema, a sequence, a view, a
 * materialized view or a type that is given away stays open. A hand-over the check answered all along is asked as before.
 */
final readonly class CreatedByTheRun
{
    /** The name under which a session reaches its own schema. */
    private const string SESSION = 'pg_temp.';

    /** The kinds whose hand-over is looked up by name, on the server and among what the run creates. */
    private const array LOOKED_UP = [
        SchemaObjectType::Schema, SchemaObjectType::Sequence, SchemaObjectType::View, SchemaObjectType::MaterializedView,
        SchemaObjectType::Type,
    ];

    /**
     * The requirements that are left to ask about, and an open one for each object the run gives away and goes on
     * after.
     *
     * A schema that is there already stays in question, also where a statement would create it with
     * `IF NOT EXISTS`. So does making another role the owner of something, which takes more than owning it, and
     * whatever the derivation left open.
     *
     * @param  string  $role  the role the migrations run as
     * @param  list<PrivilegeRequirement>  $requirements  those of the whole run
     * @param  PendingWork  $pending  the run, for the order of its statements, which the requirements do not keep
     * @return list<PrivilegeRequirement>
     */
    public static function withoutWhatItOwns(ReaderSession $session, string $role, array $requirements, PendingWork $pending): array
    {
        $new = [];
        $givenAway = [];
        $lookedUp = [];

        foreach ($requirements as $requirement) {
            if ($requirement->isNew) {
                $new[] = $requirement->object;
            }

            if (self::givesAway($requirement, $role)) {
                $identity = self::identity($requirement->objectType, $requirement->object);
                $givenAway[$identity] = true;

                if (in_array($requirement->objectType, self::LOOKED_UP, true)) {
                    $lookedUp[$identity] = $requirement;
                }
            }
        }

        [$goneOn, $unread, $created] = self::orderedHandOvers($pending, $role);
        $missing = self::missingSchemas($session, $requirements);
        $schemas = array_values(array_filter(
            $missing,
            static fn (string $schema): bool => in_array($schema, $new, true)
                && ! isset($goneOn[self::identity(SchemaObjectType::Schema, $schema)])
                && ! isset($unread[self::identity(SchemaObjectType::Schema, $schema)]),
        ));
        $left = [];

        foreach ($requirements as $requirement) {
            if (! $requirement->isDerived() || $requirement->isNew || self::givesAway($requirement, $role)) {
                $left[] = $requirement;

                continue;
            }

            if (! isset($givenAway[self::identity($requirement->objectType, $requirement->object)])
                && array_any($schemas, static fn (string $schema): bool => self::isOrIsIn($requirement->objectType, $requirement->object, $schema))) {
                continue;
            }

            if (! str_starts_with($requirement->object, self::SESSION)) {
                $left[] = $requirement;
            } elseif (in_array($requirement->class, [PrivilegeClass::Create, PrivilegeClass::Temporary], true) && ! $requirement->onItsSchema) {
                $left[] = PrivilegeRequirement::temporary($requirement->object, $requirement->objectType);
            }
        }

        foreach ($lookedUp as $identity => $handOver) {
            if (! isset($created[$identity]) && ! self::isThere($session, $role, $handOver, $missing)) {
                $left[] = self::openAboutWhatIsNotThere($handOver);
                unset($goneOn[$identity], $unread[$identity]);
            }
        }

        foreach ($goneOn as $handOver) {
            $left[] = self::openAboutWhatFollows($handOver);
        }

        foreach ($unread as $handOver) {
            $left[] = self::openAboutWhatWasNotRead($handOver);
        }

        // A schema that no statement creates and the server does not have gives the role nothing to keep, also where
        // the run hands it to that role. One that goes to another role has its question above.
        foreach (array_diff($missing, $new) as $schema) {
            if (! isset($givenAway[self::identity(SchemaObjectType::Schema, $schema)])) {
                $left[] = PrivilegeRequirement::underivable($schema, SchemaObjectType::Schema, sprintf(
                    'privilege_requirement_underivable: the schema `%s` is not there yet and no statement of the run '
                    .'creates it, so what the role may do with it was not established.',
                    $schema,
                ));
            }
        }

        return $left;
    }

    /** Whether the requirement hands its object to another role than the one the migrations run as. */
    private static function givesAway(PrivilegeRequirement $requirement, string $role): bool
    {
        return $requirement->newOwner !== null && ! OwnerChange::isTheRole($requirement->newOwner, $role);
    }

    /**
     * The hand-overs after which the run goes on in a way the questions about it do not cover, those a migration that
     * was not captured may follow, and what the run creates. All are listed by {@see self::identity()}, and each
     * hand-over once.
     *
     * Every statement is asked for its requirements on its own, so that they keep the order of the statements.
     *
     * @return array{array<string, PrivilegeRequirement>, array<string, PrivilegeRequirement>, array<string, true>}
     */
    private static function orderedHandOvers(PendingWork $pending, string $role): array
    {
        $further = new PgsqlFurtherPrivileges;
        $targetless = new PgsqlTargetlessPrivileges;
        $handOvers = [];
        $goneOn = [];
        $created = [];

        foreach ($pending->statements as $statement) {
            $needed = RequiredPrivileges::forPending(new PendingWork(statements: [$statement]), $targetless, $further);

            if ($needed === []) {
                continue;
            }

            $leavesOpen = $further->leavesTheRunOpenAfterAHandOver($statement);
            $handedOn = $further->changesNothingButAnOwner($statement) ? self::handedOnBy($needed) : null;

            foreach ($handOvers as [$handOver, $byOneThatLeavesOpen]) {
                if (self::mayMeet($handOver, $byOneThatLeavesOpen, $leavesOpen, $handedOn)) {
                    $goneOn[self::identity($handOver->objectType, $handOver->object)] ??= $handOver;
                }
            }

            foreach ($needed as $requirement) {
                if (self::isACreation($requirement)) {
                    $created[self::identity($requirement->objectType, $requirement->object)] = true;
                }

                if (self::givesAway($requirement, $role)) {
                    $handOvers[] = [$requirement, $leavesOpen];
                }
            }
        }

        $unread = [];

        foreach ($handOvers as [$handOver, $byOneThatLeavesOpen]) {
            $identity = self::identity($handOver->objectType, $handOver->object);

            if (! $pending->statementsComplete && $byOneThatLeavesOpen && ! isset($goneOn[$identity])) {
                $unread[$identity] ??= $handOver;
            }
        }

        return [$goneOn, $unread, $created];
    }

    /**
     * Whether a statement after a hand-over may meet what was handed over.
     *
     * @param  string|null  $handedOn  the object whose owner the statement changes, where it does nothing else
     */
    private static function mayMeet(PrivilegeRequirement $handOver, bool $byOneThatLeavesOpen, bool $leavesOpen, ?string $handedOn): bool
    {
        if (! $byOneThatLeavesOpen) {
            return $leavesOpen;
        }

        return $handOver->objectType === SchemaObjectType::Schema
            || $handedOn === null
            || self::lastPart($handedOn) === self::lastPart($handOver->object);
    }

    /**
     * The object a change of owner is about. `CREATE SCHEMA … AUTHORIZATION` creates its schema and is none.
     *
     * @param  list<PrivilegeRequirement>  $needed  those of one statement
     */
    private static function handedOnBy(array $needed): ?string
    {
        foreach ($needed as $requirement) {
            if ($requirement->newOwner !== null && ! $requirement->isNew) {
                return $requirement->object;
            }
        }

        return null;
    }

    /**
     * Whether the statement of the requirement creates the object it names. A schema is created by the statement that
     * takes a right on the database for it, and a right to create in one says nothing about that.
     */
    private static function isACreation(PrivilegeRequirement $requirement): bool
    {
        return $requirement->objectType === SchemaObjectType::Schema
            ? $requirement->isNew
            : in_array($requirement->class, [PrivilegeClass::Create, PrivilegeClass::Temporary], true)
                && ! $requirement->onItsSchema && ! $requirement->below instanceof DescendantReach;
    }

    /** The last part of a name, without what qualifies it and without the argument types of a routine. */
    private static function lastPart(string $name): string
    {
        return preg_match('/("(?:[^"]|"")*"|[^."(]+)(?:\(.*)?$/sD', $name, $part) === 1 ? $part[1] : $name;
    }

    /**
     * Whether the server has the object under the name the hand-over gives it.
     *
     * The catalog is read directly, because a lookup of the name is refused to a role without `USAGE` on its schema.
     * A name without its schema is there where a schema of the application's path holds it.
     *
     * @param  list<string>  $missing  the schemas the server does not have
     */
    #[RawSql(reason: 'reads pg_class and pg_type through parse_ident(); whether an object is there under the name a statement gives it has no other representation')]
    private static function isThere(ReaderSession $session, string $role, PrivilegeRequirement $handOver, array $missing): bool
    {
        if ($handOver->objectType === SchemaObjectType::Schema) {
            return ! in_array($handOver->object, $missing, true);
        }

        $objects = $handOver->objectType === SchemaObjectType::Type
            ? 'select t.typname as name, t.typnamespace as namespace from pg_catalog.pg_type t'
            : 'select c.relname as name, c.relnamespace as namespace from pg_catalog.pg_class c';

        $row = $session->read(static fn (Connection $db): array => $db->select(
            'select exists (select 1 from pg_catalog.parse_ident(?, false) as i(parts)'
            .' join ('.$objects.') o on o.name = i.parts[pg_catalog.array_length(i.parts, 1)]'
            .' join pg_catalog.pg_namespace n on n.oid = o.namespace'
            .' where case when pg_catalog.array_length(i.parts, 1) > 1 then n.nspname = i.parts[1]'
            .' else n.nspname in (select case when p.name = \'$user\' then ? else p.name end'
            .' from ('.ApplicationSearchPath::named().') p) end) as there',
            [$handOver->object, $role],
        ))[0] ?? null;

        return is_object($row) && ($row->there ?? false) === true;
    }

    /** The question that stays open about an object the run gives away and goes on after. */
    private static function openAboutWhatFollows(PrivilegeRequirement $handOver): PrivilegeRequirement
    {
        return PrivilegeRequirement::underivable($handOver->object, $handOver->objectType, sprintf(
            'privilege_requirement_underivable: the run gives the %s `%s` away and goes on after that. What the '
            .'statements after it need was asked as things stand now, so whether the role may still run them was not '
            .'established.',
            str_replace('_', ' ', $handOver->objectType->value),
            $handOver->object,
        ));
    }

    /** The question that stays open about an object the run gives away before a migration that was not captured. */
    private static function openAboutWhatWasNotRead(PrivilegeRequirement $handOver): PrivilegeRequirement
    {
        return PrivilegeRequirement::underivable($handOver->object, $handOver->objectType, sprintf(
            'privilege_requirement_underivable: the run gives the %s `%s` away, and not every pending migration could '
            .'be read. Whether the run goes on after that was not established.',
            str_replace('_', ' ', $handOver->objectType->value),
            $handOver->object,
        ));
    }

    /** The question that stays open about a hand-over of what neither the server nor the run has. */
    private static function openAboutWhatIsNotThere(PrivilegeRequirement $handOver): PrivilegeRequirement
    {
        return PrivilegeRequirement::underivable($handOver->object, $handOver->objectType, sprintf(
            'privilege_requirement_underivable: the %s `%s` is not there yet and the run gives it away. What the role '
            .'may still do %s cannot be asked of the server before it is there, so it was not established.',
            str_replace('_', ' ', $handOver->objectType->value),
            $handOver->object,
            $handOver->objectType === SchemaObjectType::Schema ? 'with it or in it' : 'with it',
        ));
    }

    /**
     * The name an object is kept under. A schema and a type are told apart from whatever else has their name, and a
     * routine goes by its name without the argument types, which a statement may leave out.
     */
    private static function identity(SchemaObjectType $type, string $object): string
    {
        return match ($type) {
            SchemaObjectType::Schema => 'schema '.$object,
            SchemaObjectType::Type => 'type '.$object,
            default => 'object '.explode('(', $object, 2)[0],
        };
    }

    /**
     * Whether the requirement is about the schema itself or about something in it.
     *
     * A table, a view or a role can go by the name of the schema and is another object, so the name alone is
     * enough only for a requirement about a schema.
     */
    private static function isOrIsIn(SchemaObjectType $type, string $object, string $schema): bool
    {
        return ($type === SchemaObjectType::Schema && $object === $schema)
            || str_starts_with($object, $schema.'.');
    }

    /**
     * The schemas the statements create or hand over and the server does not have, named as the requirements name
     * them and in the order of those names.
     *
     * @param  list<PrivilegeRequirement>  $requirements
     * @return list<string>
     */
    #[RawSql(reason: 'reads pg_namespace through parse_ident(); whether a schema is there under the name a statement gives it has no other representation')]
    private static function missingSchemas(ReaderSession $session, array $requirements): array
    {
        $named = array_values(array_unique(array_map(
            static fn (PrivilegeRequirement $requirement): string => $requirement->object,
            array_filter($requirements, static fn (PrivilegeRequirement $requirement): bool => $requirement->isNew
                || ($requirement->objectType === SchemaObjectType::Schema && $requirement->newOwner !== null)),
        )));

        if ($named === []) {
            return [];
        }

        $rows = $session->read(static fn (Connection $db): array => $db->select(
            'select s.name as missing from pg_catalog.jsonb_array_elements_text(?::pg_catalog.jsonb) as s(name)'
            .' where not exists (select 1 from pg_catalog.pg_namespace n where n.nspname = (pg_catalog.parse_ident(s.name))[1])',
            [json_encode($named, JSON_THROW_ON_ERROR)],
        ));

        $missing = [];

        foreach ($rows as $row) {
            $schema = is_object($row) ? $row->missing ?? null : null;

            if (is_string($schema)) {
                $missing[] = $schema;
            }
        }

        sort($missing, SORT_STRING);

        return $missing;
    }
}
