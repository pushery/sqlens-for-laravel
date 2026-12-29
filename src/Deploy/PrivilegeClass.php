<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

/**
 * What a pending statement needs the migration role to be allowed to do.
 *
 * ## Why classes and not privilege names
 *
 * PostgreSQL and MySQL spell the same permission differently, and one of them does not spell it as a
 * permission at all. A derivation that produced `ALTER` on MySQL and `OWNER` on PostgreSQL would
 * have two answers to one question and no way to compare them — so the derivation answers in
 * CLASSES, and each driver's own check translates one class into what its engine calls it.
 *
 * That boundary is also what keeps `src/Deploy` free of engine knowledge, which the core-purity
 * census enforces.
 */
enum PrivilegeClass: string
{
    /** Bringing an object into existence: a table, an index, a type, a sequence. */
    case Create = 'create';

    /**
     * Changing an object that already exists.
     *
     * Distinct from {@see self::Ownership} on purpose — see that case. On MySQL this really is a
     * grantable privilege; on PostgreSQL most of what falls here is not.
     */
    case Alter = 'alter';

    /** Removing an object. Separate from `Alter` because a project may grant one and not the other. */
    case Drop = 'drop';

    /**
     * Pointing a foreign key at another table.
     *
     * Its own class because it is a permission on the REFERENCED table rather than on the one being
     * altered — a role may own the child and have nothing on the parent, and that is exactly the
     * case that fails at deploy time with a message about the wrong table.
     */
    case References = 'references';

    /**
     * Writing rows, where nothing says which way: adding some or changing them.
     *
     * Kept apart from the schema classes because a project that runs migrations with a
     * schema-only role discovers the difference at the moment the backfill runs, halfway through.
     * A statement the driver reads asks for {@see self::Insert}, {@see self::Update} or
     * {@see self::Delete} instead, and a declaration may name those as well.
     */
    case Write = 'write';

    /**
     * Reading the rows of a table.
     *
     * A statement that changes rows needs it beside its own right as soon as it looks for them, computes a
     * value from a column or returns what it wrote.
     */
    case Select = 'select';

    /** Adding rows to a table. */
    case Insert = 'insert';

    /** Changing rows that are there. */
    case Update = 'update';

    /** Removing rows. Apart from `Drop`, which takes the table with them. */
    case Delete = 'delete';

    /**
     * Being the OWNER of the object.
     *
     * Its own class rather than a kind of `Alter`, and this is the distinction the whole enum exists
     * for. On PostgreSQL, `ALTER TABLE` cannot be granted: it requires ownership, and no `GRANT`
     * produces it. A model that filed it as a privilege would let a check report "grant ALTER on
     * that table" — advice that cannot be followed, given to somebody in a deploy window.
     */
    case Ownership = 'ownership';

    /**
     * Building an index on a table that already exists, or dropping one that names its table.
     *
     * Its own class because the right sits on the TABLE, and neither engine spells it as `CREATE` or
     * `DROP`: PostgreSQL requires the table's owner, MySQL the `INDEX` privilege on it. The index's own
     * name needs no right of its own: where an engine asks for one on the schema as well, its driver says
     * so in {@see FurtherPrivileges}.
     */
    case Index = 'index';

    /**
     * Putting a trigger on a table that already exists.
     *
     * Its own class because the right sits on the TABLE rather than on the trigger, and it is a grant
     * rather than ownership: PostgreSQL asks for the `TRIGGER` privilege on the table, which its owner
     * holds and another role can be given, and MySQL for `TRIGGER` as well.
     */
    case Trigger = 'trigger';

    /**
     * Emptying a table with `TRUNCATE`.
     *
     * Its own class because the engines file it under different rights. PostgreSQL grants `TRUNCATE` on
     * the table, which its owner holds and the owner of its schema, who may drop the table, does not.
     * MySQL asks for `DROP`.
     */
    case Truncate = 'truncate';

    /**
     * Keeping a table in shape: rebuilding it or its indexes, or filling a materialized view again.
     *
     * Its own class because PostgreSQL grants it as `MAINTAIN`, apart from ownership. The table's owner holds
     * it, another role can be given it, and the owner of its schema, who may drop the table, does not have it.
     */
    case Maintain = 'maintain';

    /**
     * Creating an object that belongs to the session alone.
     *
     * Its own class because the right is one on the DATABASE, `TEMPORARY` on PostgreSQL and
     * `CREATE TEMPORARY TABLES` on MySQL. Such an object lands in no schema a role may or may not create in.
     */
    case Temporary = 'temporary';
}
