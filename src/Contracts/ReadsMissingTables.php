<?php

declare(strict_types=1);

namespace Pushery\SQLens\Contracts;

/**
 * A statistics reader that can say which tables are missing, which no size can say.
 *
 * A capability beside {@see StatisticsReader} rather than a method on it. Adding a method to that
 * contract would break every reader written against it; a reader that does not implement this one
 * still works, and a check that needs the answer then treats every table as one that may exist.
 *
 * A reading that returns no row for a table cannot tell a table that is not there from one the
 * connecting role may not see, and on MySQL the two look the same. A reader implements this only
 * where its catalog lists every relation to every role, so that no row is the table missing.
 */
interface ReadsMissingTables
{
    /**
     * The names among these that name no relation where a migration's statement would look for
     * them, in the order given.
     *
     * A name the reader cannot settle is left out, so every name not returned may still be a table.
     * Read-only and bounded like a statistics reading. It throws when the reading fails, and a
     * caller then takes nothing as proven.
     *
     * @param  list<string>  $names  names as a statement writes them
     * @return list<string>
     */
    public function missingTables(array $names): array;
}
