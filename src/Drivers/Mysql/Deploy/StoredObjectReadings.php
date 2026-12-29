<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\ReaderSession;
use Throwable;

/**
 * What the grant check asks the server about triggers and routines, beside the views that list the grants.
 *
 * Those are the table a trigger is on, whether a routine is shown to be there and to which account, the grants on a
 * single routine, and whether the server lets an account without `SUPER` create the code its binary log repeats.
 */
final readonly class StoredObjectReadings
{
    public function __construct(
        private ReaderSession $session,
    ) {}

    /**
     * The table a trigger is on, or null where the server shows none of that name.
     *
     * `information_schema.TRIGGERS` lists a trigger only for a connection that holds `TRIGGER` on its table. So null
     * says that there is none or that it is not shown, and nothing tells the two apart.
     */
    public function tableOfTrigger(string $schema, string $trigger): ?string
    {
        $table = $this->first('t', 'select event_object_table as t from information_schema.TRIGGERS where trigger_schema = ? and trigger_name = ?', [$schema, $trigger]);

        return is_string($table) ? $table : null;
    }

    /**
     * Whether the server shows a routine of this name and kind. MySQL compares the name without regard to case.
     *
     * `information_schema.ROUTINES` lists a routine only for an account with a right on it, so `false` says that
     * there is none or that it is not shown.
     *
     * @param  'PROCEDURE'|'FUNCTION'  $kind
     */
    public function showsRoutine(string $schema, string $routine, string $kind): bool
    {
        $found = $this->first('n', 'select count(*) as n from information_schema.ROUTINES where routine_schema = ? and lower(routine_name) = lower(?) and routine_type = ?', [$schema, $routine, $kind]);

        return is_numeric($found) && (int) $found > 0;
    }

    /**
     * The account the reading connection is, or null where the server names none.
     *
     * @return array{user: string, host: string}|null
     */
    public function readingAccount(): ?array
    {
        $account = $this->first('a', 'select current_user() as a');
        $at = is_string($account) ? strrpos($account, '@') : false;

        return is_string($account) && $at !== false
            ? ['user' => substr($account, 0, $at), 'host' => substr($account, $at + 1)]
            : null;
    }

    /**
     * What each account of the name may do with single routines, or null where `mysql.procs_priv` cannot be read.
     *
     * No privilege view lists a grant on a routine. Among them is the one MySQL gives to whoever creates a routine,
     * so without this reading an account would look short of a right on what it created itself.
     *
     * @return array<string, list<array{privilege: string, kind: string, schema: string, routine: string}>>|null keyed by `'user'@'host'`, the spelling of `GRANTEE`
     */
    #[RawSql(reason: 'reads mysql.procs_priv, where MySQL keeps the grants on single routines; no privilege view lists them')]
    public function routineGrantsOf(string $user): ?array
    {
        try {
            $rows = $this->session->read(static fn (Connection $db): array => $db->select(
                'select User as u, Host as h, Db as d, Routine_name as r, Routine_type as k, Proc_priv as p from mysql.procs_priv where User = ?',
                [$user],
            ));
        } catch (Throwable) {
            return null;
        }

        $grants = [];

        foreach ($rows as $row) {
            $grant = is_object($row) ? array_map(strval(...), array_filter(get_object_vars($row), is_scalar(...))) : [];

            foreach (explode(',', strtoupper($grant['p'] ?? '')) as $privilege) {
                $grants["'".($grant['u'] ?? '')."'@'".($grant['h'] ?? '')."'"][] = [
                    'privilege' => $privilege,
                    'kind' => $grant['k'] ?? '',
                    'schema' => $grant['d'] ?? '',
                    'routine' => $grant['r'] ?? '',
                ];
            }
        }

        return $grants;
    }

    /** Whether MySQL gives whoever creates a routine the right to change and to drop it, as it does unless it is told not to. */
    public function givesARoutineToItsCreator(): bool
    {
        return $this->isOn('select @@global.automatic_sp_privileges as v');
    }

    /**
     * Whether the server takes a trigger and a function only from an account with `SUPER`, and answers any other
     * with error 1419.
     *
     * It does so while it writes a binary log, unless `log_bin_trust_function_creators` tells it to trust every
     * account that holds the right to create one.
     */
    public function keepsLoggedCodeToSuper(): bool
    {
        return $this->isOn('select @@global.log_bin = 1 and @@global.log_bin_trust_function_creators = 0 as v');
    }

    /** @param  literal-string  $sql */
    private function isOn(string $sql): bool
    {
        $value = $this->first('v', $sql);

        return is_numeric($value) && (int) $value === 1;
    }

    /**
     * One column of the first row, or null where there is none.
     *
     * @param  literal-string  $sql
     * @param  list<string>  $bindings
     */
    #[RawSql(reason: 'reads information_schema.TRIGGERS and ROUTINES, the reading account and global system variables. The text is typed literal-string, and the names travel as bindings')]
    private function first(string $column, string $sql, array $bindings = []): bool|float|int|string|null
    {
        $row = $this->session->read(static fn (Connection $db): array => $db->select($sql, $bindings))[0] ?? null;
        $value = is_object($row) ? get_object_vars($row)[$column] ?? null : null;

        return is_scalar($value) ? $value : null;
    }
}
