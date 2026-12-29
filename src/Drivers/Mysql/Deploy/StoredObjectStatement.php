<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\StringLiteralMask;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Drivers\Mysql\Canonical\MysqlCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * A statement that creates, changes or drops a trigger, a procedure, a function or an event, or creates or changes
 * a view, taken apart.
 *
 * MySQL keeps the text of such an object and runs it later, and the statements for all five begin alike: an
 * account may be named as the definer before the word for the kind stands. What the statement needs, the table a
 * trigger is on and the code a binary log repeats all follow from the same words, so they are read here once.
 *
 * `DROP VIEW` takes a list of names and is not read here.
 */
final readonly class StoredObjectStatement
{
    private const string NAME = MysqlFurtherPrivileges::NAME;

    private function __construct(
        /** Whether it creates the object. One that neither creates nor drops it changes it. */
        public bool $creates,
        public bool $drops,
        /** Whether `OR REPLACE` lets it take the place of one that is there. */
        public bool $replaces,
        /** Whether `IF NOT EXISTS` makes it create nothing where an object of the name is there. */
        public bool $unlessThere,
        public SchemaObjectType $type,
        /** Whether the routine is a function. */
        public bool $isFunction,
        public string $name,
        /** The table a trigger is put on. */
        public ?string $table,
        /** The name an event gets, where the statement changes it. */
        public ?string $newName,
        /** Whether it names a definer other than the account that runs it. The name of that one is a literal, and blank. */
        public bool $namesADefiner,
    ) {}

    /** The statement of a capture taken apart, or null where it is about none of the five. */
    public static function of(CapturedStatement $statement, MysqlCanonicalization $canonicalization = new MysqlCanonicalization): ?self
    {
        return self::read(
            rtrim(StringLiteralMask::forDriver($canonicalization)->apply($statement->judgedSql() ?? $statement->rawSql), '; '),
            $canonicalization,
        );
    }

    /**
     * @param  string  $sql  without its comments, the contents of its literals and a semicolon at its end
     */
    public static function read(string $sql, MysqlCanonicalization $canonicalization = new MysqlCanonicalization): ?self
    {
        if (preg_match(
            '/^(?<verb>CREATE|ALTER|DROP)\s+(?<replaces>OR\s+REPLACE\s+)?(?:ALGORITHM\s*=\s*\w+\s+)?(?:DEFINER\s*=\s*(?<definer>.+?)\s+)?(?:SQL\s+SECURITY\s+\w+\s+)?'
            .'(?<kind>VIEW|TRIGGER|PROCEDURE|FUNCTION|EVENT)\s+(?<condition>IF\s+(?:NOT\s+)?EXISTS\s+)?(?<name>'.self::NAME.')(?<rest>.*)$/isD',
            $sql,
            $parts,
        ) !== 1) {
            return null;
        }

        $kind = strtoupper($parts['kind']);
        $drops = strcasecmp($parts['verb'], 'DROP') === 0;
        $table = $kind === 'TRIGGER' && preg_match('/^\s*(?:BEFORE|AFTER)\s+(?:INSERT|UPDATE|DELETE)\s+ON\s+('.self::NAME.')/i', $parts['rest'], $on) === 1
            ? self::canonical($on[1], $canonicalization)
            : null;

        // A function from a library is another kind of object, and a new trigger whose table is not read says too little.
        $isUnread = match ($kind) {
            'VIEW' => $drops,
            'TRIGGER' => ! $drops && $table === null,
            'FUNCTION' => preg_match('/^\s*RETURNS\s+\w+\s+SONAME\b/i', $parts['rest']) === 1,
            default => false,
        };

        if ($isUnread) {
            return null;
        }

        $creates = strcasecmp($parts['verb'], 'CREATE') === 0;

        return new self(
            creates: $creates,
            drops: $drops,
            replaces: $parts['replaces'] !== '',
            unlessThere: $creates && $parts['condition'] !== '',
            type: match ($kind) {
                'VIEW' => SchemaObjectType::View,
                'TRIGGER' => SchemaObjectType::Trigger,
                'EVENT' => SchemaObjectType::Event,
                default => SchemaObjectType::Routine,
            },
            isFunction: $kind === 'FUNCTION',
            name: self::canonical($parts['name'], $canonicalization),
            table: $table,
            // Behind `DO` stands what the event runs, and a table can be renamed there.
            newName: $kind === 'EVENT' && preg_match('/^(?:`(?:[^`]|``)*`|(?!\bDO\b)[^`])*?\bRENAME\s+TO\s+('.self::NAME.')/i', $parts['rest'], $renamed) === 1
                ? self::canonical($renamed[1], $canonicalization)
                : null,
            namesADefiner: $parts['definer'] !== '' && preg_match('/^CURRENT_USER(?:\s*\(\s*\))?$/iD', $parts['definer']) !== 1,
        );
    }

    /**
     * Whether a server with a binary log repeats on its replicas what the created object does, statement by
     * statement: a trigger and a function run inside the statements of others. A procedure and an event do not.
     */
    public function isRepeatedByTheLog(): bool
    {
        return $this->creates && ($this->type === SchemaObjectType::Trigger || $this->isFunction);
    }

    /** The name as a target of a statement carries it. One with more parts than two stays as written. */
    private static function canonical(string $name, MysqlCanonicalization $canonicalization): string
    {
        $identifier = Identifier::parse($name, $canonicalization);

        return $identifier instanceof Identifier ? $identifier->canonical() : $name;
    }
}
