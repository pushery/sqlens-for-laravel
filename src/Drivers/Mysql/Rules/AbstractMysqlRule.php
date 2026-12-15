<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Rules;

use LogicException;
use Override;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\DowntimeUndetermined;
use Pushery\SQLens\Rules\AbstractSafetyRule;
use Pushery\SQLens\Rules\ServerVersion;
use Pushery\SQLens\Rules\VersionWindow;

/**
 * The base of the MySQL safety-rule family.
 *
 * Everything a rule needs — identity derivation, the canonical-only judge()/verdict()
 * seam, the finding's shape, the metadata defaults (including the version window that
 * carries `minVersion`/`maxVersion`) — lives on the driver-neutral {@see AbstractSafetyRule}
 * in Core, because none of it is MySQL-specific: the very same base carries the PostgreSQL
 * family and the driver-neutral lifecycle rules. This class adds nothing but a name, so the
 * MySQL rules read as a family and a future MySQL-only convention has one obvious home. The
 * inherited `DOCUMENTATION_BASE` constant and `slug()` helper stay reachable as
 * `AbstractMysqlRule::…`, so the MySQL completeness test needs no change.
 *
 * The one thing it does add is the version floor, and it belongs to the family rather than to each
 * rule. Every rule here was written against MySQL 8.4 — the online-DDL matrix it reads is keyed per
 * version window, the behaviors it reports were measured on 8.4, and the driver refuses to run
 * against anything older. A rule that left its window unbounded would be claiming to hold on
 * versions nobody checked it against, which is the cargo-cult the version axis exists to prevent.
 * Declared once, so no rule can forget it and none can disagree unnoticed.
 */
abstract class AbstractMysqlRule extends AbstractSafetyRule
{
    /**
     * The engine floor this family was written against, and the floor the driver enforces.
     *
     * Read by `versionWindow()` below and by the MySQL driver's `minimumServerVersion()`, so the
     * window every rule inherits and the floor the driver checks a server against are this one value.
     */
    public const string MINIMUM_SERVER_VERSION = '8.4';

    #[Override]
    public function versionWindow(): VersionWindow
    {
        $floor = ServerVersion::parsePin(self::MINIMUM_SERVER_VERSION, 'mysql');

        return VersionWindow::from($floor instanceof ServerVersion ? $floor : throw new LogicException('the MySQL floor is not a version the pin grammar reads'));
    }

    /**
     * The class a remediation template names for a derived answer: the class where it is known,
     * none where the rule could not settle it. A template states what a sequence costs, and it
     * has nothing to state about a class nobody established.
     */
    protected function knownDowntimeClass(DowntimeClass|DowntimeUndetermined|null $derived): ?DowntimeClass
    {
        return $derived instanceof DowntimeClass ? $derived : null;
    }
}
