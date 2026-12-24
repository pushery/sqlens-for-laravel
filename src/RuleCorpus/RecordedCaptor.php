<?php

declare(strict_types=1);

namespace Pushery\SQLens\RuleCorpus;

use Pushery\SQLens\Capture\CaptureResult;
use Pushery\SQLens\Capture\CaptureRun;
use Pushery\SQLens\Capture\CaptureSection;
use Pushery\SQLens\Contracts\Captor;
use Pushery\SQLens\Subjects\CaptureMode;

/**
 * A captor that hands back results it was given rather than capturing anything.
 *
 * The corpus holds statements, not migration files, so this is how its statements enter the chain
 * a capture would put them through. It answers each section with the results recorded for it,
 * whatever migrations it is asked about.
 */
final readonly class RecordedCaptor implements Captor
{
    /**
     * @param  list<CaptureResult>  $up  what `up()` sent, one result per migration
     * @param  list<CaptureResult>  $down  what `down()` sent, for the migrations that show one
     */
    public function __construct(
        private array $up,
        private array $down,
    ) {}

    public function capture(iterable $migrations, CaptureSection $section): CaptureRun
    {
        return CaptureRun::of($section === CaptureSection::Down ? $this->down : $this->up, $this->mode());
    }

    public function mode(): CaptureMode
    {
        return CaptureMode::Pretend;
    }
}
