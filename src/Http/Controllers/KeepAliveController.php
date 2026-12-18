<?php

namespace Webimpian\Sso\Http\Controllers;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Webimpian\Sso\Portal;

// KeepSsoSession does the work, so a ping can't revive an idle or ended session.
class KeepAliveController
{
    private const REPORT_SECONDS = 600;

    // Only this route reports: other requests may be background polls.
    public function __invoke(Request $request, Portal $portal): Response
    {
        $session = $request->session();
        $sid = $session->get('sso.sid');
        $now = now()->getTimestamp();

        if (is_string($sid) && $now - (int) $session->get('sso.reported_at', 0) >= self::REPORT_SECONDS) {
            // Set first, so a portal outage waits a full interval.
            $session->put('sso.reported_at', $now);
            $portal->reportActivity($sid);
        }

        return response()->noContent();
    }
}
