<?php

declare(strict_types=1);

namespace Pushery\SQLens\Tools\Squawk;

use Pushery\SQLens\Findings\Finding;

/**
 * Leaves out a timeout finding of the tool where the project keeps the own rule for that timeout quiet.
 *
 * `pgsql.expected_timeouts` is a project's declaration of the timeouts a migration has to set, and an
 * own timeout rule for a timeout the list leaves out stays quiet. The tool states the same requirement
 * in three forms: two map to those rules, and a combined one shares their de-duplication group. A
 * project that declared it sets its timeouts another way would otherwise see the tool alone block every
 * migration that takes a lock, because no own finding remains for a tool finding to confirm.
 *
 * The map says which form follows which rule: a form mapped to a quiet rule is left out, and so is a
 * form without a rule of its own in the group of a quiet one, because it stands for every rule of that
 * group. Which own rules are quiet is the driver's to say.
 */
final readonly class SquawkTimeoutDemands
{
    /**
     * @param  list<string>  $quietRules  the ids of the own rules the project's configuration keeps quiet
     */
    public function __construct(
        private SquawkRuleMap $map,
        private array $quietRules,
    ) {}

    /**
     * The findings, without a tool finding that demands what a quiet own rule would.
     *
     * @param  list<Finding>  $findings
     * @return list<Finding>
     */
    public function keep(array $findings): array
    {
        if ($this->quietRules === []) {
            return $findings;
        }

        $groups = $this->quietGroups();

        return array_values(array_filter($findings, fn (Finding $finding): bool => $this->asked($finding, $groups)));
    }

    /** @param  list<string>  $groups  the de-duplication groups the quiet own rules sit in */
    private function asked(Finding $finding, array $groups): bool
    {
        if (! str_starts_with($finding->ruleId, SquawkFindingMapper::ID_PREFIX)) {
            return true;
        }

        $mapping = $this->map->for(substr($finding->ruleId, strlen(SquawkFindingMapper::ID_PREFIX)));

        if (! $mapping instanceof SquawkRuleMapping) {
            return true;
        }

        if ($mapping->sqlensRule !== null) {
            return ! in_array($mapping->sqlensRule, $this->quietRules, true);
        }

        return $mapping->dedupeGroup === null || ! in_array($mapping->dedupeGroup, $groups, true);
    }

    /** @return list<string> the de-duplication groups the quiet own rules sit in */
    private function quietGroups(): array
    {
        $groups = [];

        foreach ($this->map->rules() as $rule) {
            $mapping = $this->map->for($rule);

            if ($mapping instanceof SquawkRuleMapping && $mapping->sqlensRule !== null && $mapping->dedupeGroup !== null && in_array($mapping->sqlensRule, $this->quietRules, true)) {
                $groups[] = $mapping->dedupeGroup;
            }
        }

        return $groups;
    }
}
