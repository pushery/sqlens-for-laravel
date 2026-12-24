<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

/**
 * What one piece of a split batch is — and the reason splitting returns a kind at all.
 *
 * A batch read from a hand-written `.sql` file holds two different things. Most of it is SQL the
 * server executes. Some of it is addressed to the CLIENT — `\i other.sql`, `\set ON_ERROR_STOP on` —
 * and the server never sees those lines at all. They are not statements, they do not end at a
 * semicolon, and a consumer that treats one as SQL is holding something the parser will never
 * accept. And a piece can hold comments alone, behind the last semicolon or between two of them.
 *
 * Handing both back as plain strings would make that distinction a guess at every call site. The
 * kind makes it a property.
 */
enum StatementPartKind: string
{
    /** Something the server executes. */
    case Sql = 'sql';

    /**
     * A client directive: a line the SQL client interprets and the server never receives.
     *
     * `psql`'s backslash commands are the only instance today. It is a KIND rather than a driver
     * name because the property that matters downstream is "not SQL", not "PostgreSQL".
     */
    case ClientDirective = 'client_directive';

    /**
     * Comments with no statement among them, where one could stand: `DROP TABLE a; -- done` ends in such a
     * piece. The server has nothing to run there.
     *
     * A comment beside a statement belongs to the text of that statement, and a comment whose text the
     * server runs makes the piece SQL.
     */
    case Comment = 'comment';
}
