<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

use Pushery\SQLens\Capture\CapturedStatement;

/**
 * What a driver knows about the rights a statement needs that its kind and its targets do not show.
 *
 * {@see RequiredPrivileges} reads one right per object, and for most statements that is the whole
 * answer. Some need another one that no target shows: PostgreSQL lets only a role that may create in a
 * table's schema rename the table or build an index on it, whoever owns it, and MySQL asks for rights
 * on the new name of a table as well as on the old one. And a few need another right than the one their
 * kind stands for. Which statements those are is a question about the engine, so the driver answers it.
 */
interface FurtherPrivileges
{
    /**
     * The rights the statement needs beside the ones on its own objects, each named the way a target
     * names its object. Empty where those are all it needs.
     *
     * @return list<PrivilegeRequirement>
     */
    public function furtherRequirementsOf(CapturedStatement $statement): array;

    /**
     * The rights the statement needs on the objects it names, where the engine asks for others than the kind
     * of the statement stands for. They take the place of those, and an empty list means that there is no
     * right to ask about.
     *
     * The list may also hold {@see PrivilegeRequirement::nameLetGo()}, which is no right: it says that the statement
     * drops an object of the session, so that its name is free again. {@see RequiredPrivileges} reads it and never
     * returns it.
     *
     * @return list<PrivilegeRequirement>|null `null` where the kind of the statement is right
     */
    public function ownRequirementsOf(CapturedStatement $statement): ?array;
}
