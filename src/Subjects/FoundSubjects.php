<?php

declare(strict_types=1);

namespace Pushery\SQLens\Subjects;

/**
 * The tables and columns a migration's `up()` asks about before it decides what to build, the
 * tables it creates from a column list, the raw `CREATE TABLE` texts it runs, the raw texts that
 * may write rows, and whether its `down()` can refuse, read statically by the pre-scan.
 *
 * `if (! Schema::hasTable('ledger')) { Schema::create('ledger', ...); }` builds the table only where
 * it is missing. On a database where an earlier install already holds it, `up()` builds nothing, and
 * a `down()` that drops it deletes rows this migration never wrote. The captured statements cannot
 * show that: under pretend the question is answered with nothing, so the `CREATE` is captured as if
 * it always ran. The parse is the one place the question can be seen.
 *
 * The parse is also the one place a migration the pre-scan keeps from running says what it builds.
 * Its statements are never captured, so a later statement of the same batch that rewrites a table
 * it creates finds no `CREATE TABLE` to say the table starts empty. A text of the same migration
 * can fill that table, and only the parse says that too.
 */
final readonly class FoundSubjects
{
    /**
     * @param  list<string>  $asked  the tables `up()` asks about, and the columns as `table.column`,
     *                               lower-cased and sorted, each named by a literal in the call
     * @param  bool  $downCanRefuse  whether `down()`, or a method it runs, can throw: a rollback that
     *                               refuses while the data is there takes nothing with it
     * @param  list<string>  $created  the tables `up()` creates with `Schema::create()` and a closure,
     *                                 lower-cased and sorted, each named by a literal in the call. A
     *                                 closure builds the table from a column list, never from a query,
     *                                 so the table holds no rows when it is created. Behind a guard
     *                                 the call runs only where the table is missing, so a reader that
     *                                 takes such a table for empty asks first whether it is missing
     * @param  list<string>  $rawCreates  the texts holding a `CREATE TABLE` that `up()` hands to
     *                                    `DB::statement()` or `DB::unprepared()` as a literal, as
     *                                    written, sorted and each once. The parse knows no engine,
     *                                    so what a text creates is for the reader to decide with the
     *                                    canonicalization of the connection's driver
     * @param  list<string>  $rawWrites  the texts holding a word that writes rows that `up()` hands to
     *                                   a method which runs a whole statement, on the `DB` facade or on
     *                                   a connection, as a literal, as written, sorted and each once.
     *                                   Which table such a text fills, and whether from another source,
     *                                   is for the reader to decide
     */
    public function __construct(
        public array $asked,
        public bool $downCanRefuse,
        public array $created = [],
        public array $rawCreates = [],
        public array $rawWrites = [],
    ) {}
}
