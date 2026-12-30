<?php

declare(strict_types=1);

namespace Pushery\SQLens\Capture\PreScan;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\ArrayItem;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\CallLike;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\Throw_;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use Pushery\SQLens\Analyse\RawSqlSinks;
use Pushery\SQLens\Canonical\EmptyCreates;
use Pushery\SQLens\Capture\PreScan\Catalog\CatalogEntry;
use Pushery\SQLens\Capture\PreScan\Catalog\PreScanCatalog;
use Pushery\SQLens\Capture\PreScan\Catalog\PreScanCatalogs;
use Pushery\SQLens\Subjects\FoundSubjects;

/**
 * Reads {@see FoundSubjects} off a parsed migration: the tables and columns `up()` asks about in a
 * guard, the tables it creates from a column list, the raw `CREATE TABLE` texts it runs, the raw texts
 * that may write rows, and whether `down()` can throw.
 *
 * A question counts where it decides a branch, the reading {@see SchemaIntrospectionGuardDetector}
 * makes, so a guard whose answer reaches the branch through a variable or a helper's return counts
 * as well. It counts for `up()` where it stands in a method `up()` runs. And it names only what the
 * call names with a literal: `Schema::hasTable($this->table)` asks about a table the parse cannot
 * name, and a guessed name would point a finding at the wrong one.
 */
final readonly class FoundSubjectsReader
{
    private PreScanCatalog $guards;

    public function __construct(?PreScanCatalogs $catalogs = null)
    {
        $this->guards = ($catalogs ?? PreScanCatalogs::bundled())->catalog(PreScanCatalogs::INTROSPECTION_GUARDS);
    }

    /**
     * What the file says, or null where the methods `up()` and `down()` run cannot be told apart,
     * because one of them calls a method of its own class by a name known only at run time.
     */
    public function read(ScannedMigration $migration): ?FoundSubjects
    {
        $up = $migration->scopesReachedFrom('up');
        $down = $migration->scopesReachedFrom('down');

        if ($up === null || $down === null) {
            return null;
        }

        $asked = [];
        $created = [];
        $rawCreates = [];
        $rawWrites = [];

        foreach ($migration->calls() as $call) {
            if (! in_array($call['scope'], $up, true)) {
                continue;
            }

            // Inside a condition or not: a guard decides whether the create runs, and a reader that
            // takes the table for empty asks whether it is missing before it does.
            if ($call['target']->targets(Schema::class, 'create')) {
                array_push($created, ...$this->createdBy($call['node']));
            }

            if ($call['target']->targets(DB::class, 'statement') || $call['target']->targets(DB::class, 'unprepared')) {
                array_push($rawCreates, ...$this->rawCreateIn($call['node']));
            }

            if ($this->runsStatement($call['target'])) {
                array_push($rawWrites, ...$this->rawWriteIn($call['node']));
            }

            if (! $call['context']->insideCondition) {
                continue;
            }

            $entry = $this->guards->match($call['target']);

            if ($entry instanceof CatalogEntry) {
                array_push($asked, ...$this->subjectsOf($call['node'], $entry->kind));
            }
        }

        $asked = array_values(array_unique($asked));
        sort($asked, SORT_STRING);
        $created = array_values(array_unique($created));
        sort($created, SORT_STRING);
        $rawCreates = array_values(array_unique($rawCreates));
        sort($rawCreates, SORT_STRING);
        $rawWrites = array_values(array_unique($rawWrites));
        sort($rawWrites, SORT_STRING);

        return new FoundSubjects($asked, $this->canThrow($migration, $down), $created, $rawCreates, $rawWrites);
    }

    /**
     * Whether this call runs a whole statement: any such method of the `DB` facade, since one that
     * names a query runs a write as well, and a method only a connection has on a receiver the parse
     * cannot resolve, as in `DB::connection()->statement()`.
     */
    private function runsStatement(CallTarget $target): bool
    {
        $method = (string) $target->method;

        if ($target->class === null) {
            return array_any(RawSqlSinks::CONNECTION_ONLY_SINKS, static fn (string $sink): bool => strcasecmp($method, $sink) === 0);
        }

        return array_any(RawSqlSinks::STATEMENT_SINKS, static fn (string $sink): bool => $target->targets(DB::class, $sink));
    }

    /**
     * The table a `Schema::create()` call builds from a column list, where a literal names it and a
     * closure defines it. Nothing for a name the parse cannot read, and nothing without a closure:
     * a callable held in a variable could come from anywhere, and the parse cannot see what it does.
     *
     * @return list<string>
     */
    private function createdBy(Node $call): array
    {
        $arguments = $call instanceof CallLike && ! $call->isFirstClassCallable() ? $call->getArgs() : [];
        $table = $this->literalsAt($arguments, 0)[0] ?? null;
        $blueprint = $arguments[1] ?? null;

        if ($table === null || ! $blueprint instanceof Arg) {
            return [];
        }

        return $blueprint->value instanceof Closure || $blueprint->value instanceof ArrowFunction ? [$table] : [];
    }

    /**
     * The text a raw statement call runs, where it is a literal that holds a `CREATE TABLE`.
     *
     * The words only leave out the other statements. Which table a text creates, and from what, is
     * read by the canonicalization of the connection's driver.
     *
     * @return list<string>
     */
    private function rawCreateIn(Node $call): array
    {
        $sql = $this->textOf($call);

        return $sql !== null && preg_match('/\bCREATE\b[A-Z\s]*\bTABLE\b/i', $sql) === 1 ? [$sql] : [];
    }

    /**
     * The text a raw statement call runs, where it is a literal that holds a word that writes rows.
     *
     * @return list<string>
     */
    private function rawWriteIn(Node $call): array
    {
        $sql = $this->textOf($call);

        return $sql !== null && EmptyCreates::mayWrite($sql) ? [$sql] : [];
    }

    /**
     * The text a raw statement call runs, where it is a literal. A nowdoc is one, and so is a heredoc
     * without a variable. Null for a text put together at run time: the parse cannot see what it says.
     */
    private function textOf(Node $call): ?string
    {
        $arguments = $call instanceof CallLike && ! $call->isFirstClassCallable() ? $call->getArgs() : [];
        $sql = ($arguments[0] ?? null)?->value;

        return $sql instanceof String_ ? $sql->value : null;
    }

    /**
     * The table a table guard asks about, or the columns a column guard asks about as
     * `table.column`, where the call names them with literals. Nothing for any other guard: an
     * index or the shape of a column holds no rows a rollback could take.
     *
     * @return list<string>
     */
    private function subjectsOf(Node $call, string $kind): array
    {
        $arguments = $call instanceof CallLike && ! $call->isFirstClassCallable() ? $call->getArgs() : [];
        $table = $this->literalsAt($arguments, 0)[0] ?? null;

        if ($table === null) {
            return [];
        }

        return match ($kind) {
            'table_guard' => [$table],
            'column_guard' => array_map(static fn (string $column): string => $table.'.'.$column, $this->literalsAt($arguments, 1)),
            default => [],
        };
    }

    /**
     * The names the argument at this position gives, or none where the call has no such argument.
     *
     * @param  array<Arg>  $arguments
     * @return list<string>
     */
    private function literalsAt(array $arguments, int $position): array
    {
        $argument = $arguments[$position] ?? null;

        return $argument instanceof Arg ? $this->literals($argument->value) : [];
    }

    /**
     * The names a literal string or an array of literal strings gives, lower-cased.
     *
     * @return list<string>
     */
    private function literals(Node $value): array
    {
        $values = $value instanceof Array_
            ? array_map(static fn (?ArrayItem $item): ?Node => $item?->value, $value->items)
            : [$value];

        $names = [];

        foreach ($values as $node) {
            if ($node instanceof String_ && $node->value !== '') {
                $names[] = strtolower($node->value);
            }
        }

        return $names;
    }

    /**
     * Whether one of these function-likes holds a `throw`.
     *
     * @param  list<string>  $scopes
     */
    private function canThrow(ScannedMigration $migration, array $scopes): bool
    {
        $finder = new NodeFinder;

        $functions = $finder->find(
            $migration->ast,
            static fn (Node $node): bool => ($node instanceof ClassMethod || $node instanceof Function_) && in_array($node->name->toString(), $scopes, true),
        );

        return $finder->findFirstInstanceOf($functions, Throw_::class) instanceof Throw_;
    }
}
