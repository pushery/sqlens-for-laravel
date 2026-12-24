<?php

declare(strict_types=1);

namespace Pushery\SQLens\RuleCorpus;

/**
 * One migration that an example of the rule register describes.
 *
 * An example is the body of `up()`, written for a reader, and two kinds of comment line give it
 * more structure. A line opening `// Migration 2`, or a later number, starts the next migration,
 * and a line opening `// down()` starts the rollback of the migration it sits in. A migration whose
 * text says `withinTransaction = false` runs outside a transaction, the way that property reads on
 * a Laravel migration, and one whose text names `#[SqlensAllowDestructive]` declares the opt-in
 * that attribute stands for. These are the readings the package's own checks of its examples use,
 * so an example means the same thing to the corpus as to them.
 */
final readonly class ExampleMigration
{
    public function __construct(
        public string $up,
        public ?string $down,
        public bool $withinTransaction,
        public bool $allowsDestructive,
    ) {}

    /**
     * The migrations an example describes, in the order it describes them.
     *
     * A part that holds nothing but whitespace describes no migration. It appears where an example
     * opens with the marker of its second migration.
     *
     * @return list<self>
     */
    public static function listOf(string $example): array
    {
        $migrations = [];

        foreach (preg_split('/^(?=\/\/ Migration [2-9])/m', $example) ?: [] as $text) {
            if (trim($text) === '') {
                continue;
            }

            $halves = preg_split('/^(?=\/\/ down\(\))/m', $text, 2) ?: [$text];

            $migrations[] = new self(
                $halves[0],
                $halves[1] ?? null,
                ! str_contains($text, 'withinTransaction = false'),
                str_contains($text, '#[SqlensAllowDestructive'),
            );
        }

        return $migrations;
    }
}
