<?php

declare(strict_types=1);

namespace Pushery\SQLens\Subjects;

/**
 * The tables and columns a migration's `up()` asks about before it decides what to build, the
 * tables it creates from a column list, and whether its `down()` can refuse, read statically by
 * the pre-scan.
 *
 * `if (! Schema::hasTable('ledger')) { Schema::create('ledger', ...); }` builds the table only where
 * it is missing. On a database where an earlier install already holds it, `up()` builds nothing, and
 * a `down()` that drops it deletes rows this migration never wrote. The captured statements cannot
 * show that: under pretend the question is answered with nothing, so the `CREATE` is captured as if
 * it always ran. The parse is the one place the question can be seen.
 *
 * The parse is also the one place a migration the pre-scan keeps from running says what it builds.
 * Its statements are never captured, so a later statement of the same batch that rewrites a table
 * it creates finds no `CREATE TABLE` to say the table starts empty.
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
     */
    public function __construct(
        public array $asked,
        public bool $downCanRefuse,
        public array $created = [],
    ) {}
}
