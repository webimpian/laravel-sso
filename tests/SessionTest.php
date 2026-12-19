<?php

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Webimpian\Sso\Events\StaffRestored;
use Webimpian\Sso\Events\StaffRevoked;
use Webimpian\Sso\Sso;
use Webimpian\Sso\Tests\User;

beforeEach(function () {
    User::create(['name' => 'Aina', 'email' => 'aina@example.com']);
});

function activityReports(): Collection
{
    return Http::recorded(fn (Request $request) => $request->url() === 'https://portal.test/api/sessions/active')->values();
}

it('ends the app session the portal says has ended', function () {
    $this->signIn();

    $this->post('auth/sso/backchannel-logout', ['logout_token' => $this->logoutToken()])->assertOk();

    $this->get('dashboard')->assertRedirect('http://localhost/auth/sso/login');
    $this->assertGuest();
});

it('only ends the session named in the logout token', function () {
    $this->signIn();

    $this->post('auth/sso/backchannel-logout', ['logout_token' => $this->logoutToken(['sid' => 'another-session'])])->assertOk();

    $this->get('dashboard')->assertOk();
});

it('rejects logout tokens it cannot trust', function (array $claims) {
    $this->signIn();

    $this->post('auth/sso/backchannel-logout', ['logout_token' => $this->logoutToken($claims)])->assertStatus(400);

    $this->get('dashboard')->assertOk();
})->with([
    'an ID token' => [['nonce' => 'abc']],
    'no logout event' => [['events' => []]],
    'another app' => [['aud' => 'other-client']],
    'expired' => [['exp' => time() - 120]],
]);

it('ends an idle session and asks for a full sign-in to come back', function () {
    $this->signIn(['idle_timeout' => 1800]);

    $this->travel(29)->minutes();
    $this->get('dashboard')->assertOk();

    $this->travel(31)->minutes();
    $this->get('dashboard')->assertRedirect('http://localhost/auth/sso/login');
    $this->assertGuest();

    expect($this->portalQuery($this->get('auth/sso/login'))['prompt'])->toBe('login');
});

it('tells background requests the session ended instead of redirecting them', function () {
    $this->signIn(['idle_timeout' => 1800]);
    $this->travel(31)->minutes();

    $this->getJson('dashboard')->assertStatus(419);
});

it('counts a keep-alive ping as activity, so reading or typing a long form is not idle', function () {
    $this->signIn(['idle_timeout' => 1800]);

    $this->travel(20)->minutes();
    $this->postJson('auth/sso/active')->assertNoContent();

    $this->travel(20)->minutes();
    $this->get('dashboard')->assertOk();
});

it('never lets a keep-alive ping bring back a session that already went idle', function () {
    $this->signIn(['idle_timeout' => 1800]);
    $this->travel(31)->minutes();

    $this->postJson('auth/sso/active')->assertStatus(419);
    $this->assertGuest();
});

it('tells the portal about activity once, then not again for 10 minutes', function () {
    $this->signIn();

    $this->postJson('auth/sso/active')->assertNoContent();
    $this->travel(9)->minutes();
    $this->postJson('auth/sso/active')->assertNoContent();

    expect(activityReports())->toHaveCount(1);
    expect(activityReports()[0][0])
        ->hasHeader('Authorization', 'Basic '.base64_encode('app-client:app-secret'))->toBeTrue()
        ->data()->toBe(['sid' => 'session-1']);

    $this->travel(1)->minutes();
    $this->postJson('auth/sso/active')->assertNoContent();

    expect(activityReports())->toHaveCount(2);
});

it('keeps the ping working when the portal is down or refuses the report', function (Closure $portal) {
    $reports = 0;
    $this->activityAnswer = function () use (&$reports, $portal) {
        $reports++;

        return $portal();
    };
    $this->signIn();

    $this->postJson('auth/sso/active')->assertNoContent();
    $this->travel(5)->minutes();
    $this->postJson('auth/sso/active')->assertNoContent();

    expect($reports)->toBe(1);
})->with([
    'an outage' => [fn () => throw new ConnectionException('Portal down')],
    'an older portal' => [fn () => Http::response('', 404)],
]);

it('reports nothing for a session with no portal session ID', function () {
    $this->signIn(['sid' => null]);

    $this->postJson('auth/sso/active')->assertNoContent();

    expect(activityReports())->toBeEmpty();
});

it('reports nothing once the session has gone idle', function () {
    $this->signIn(['idle_timeout' => 1800]);
    $this->travel(31)->minutes();

    $this->postJson('auth/sso/active')->assertStatus(419);

    expect(activityReports())->toBeEmpty();
});

it('only counts the ping as activity, never an ordinary request', function () {
    $this->signIn();

    $this->get('dashboard')->assertOk();

    expect(activityReports())->toBeEmpty();
});

it('adds the idle warning to pages when the app has an idle timeout', function () {
    $this->signIn(['idle_timeout' => 1800]);

    expect(view('sso::keep-alive')->render())->toContain('const idle = 1800 * 1000')->toContain('"\\/auth\\/sso\\/active"');
});

it('pings on activity without an idle timeout, and shows no warning', function () {
    $this->signIn();

    expect(view('sso::keep-alive')->render())->toContain('const idle = 0 * 1000')->toContain('"\\/auth\\/sso\\/active"');
});

it('leaves pages alone for someone who did not sign in through the portal', function () {
    $this->actingAs(User::first());

    expect(trim(view('sso::keep-alive')->render()))->toBe('');
});

it('checks access with the portal silently once the interval passes', function () {
    $this->signIn(['access_check_interval' => 600]);

    $this->get('dashboard')->assertOk();

    $this->travel(11)->minutes();

    expect($this->portalQuery($this->get('dashboard'))['prompt'])->toBe('none');
});

it('never checks access on a form post or a partial reload', function () {
    $this->signIn(['access_check_interval' => 600]);
    $this->travel(11)->minutes();

    $this->post('notes')->assertOk();
    $this->get('dashboard', ['X-Inertia' => 'true', 'X-Inertia-Partial-Component' => 'Dashboard'])->assertOk();
});

it('sends Inertia visits to the portal with a full page visit', function () {
    $this->signIn(['access_check_interval' => 600]);
    $this->travel(11)->minutes();

    $this->get('dashboard', ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest'])
        ->assertStatus(409)
        ->assertHeader('X-Inertia-Location');
});

it('loads a Livewire SPA visit natively when the access check is due, without using up the check', function () {
    $this->signIn(['access_check_interval' => 600]);
    $this->travel(11)->minutes();

    $this->get('dashboard', ['X-Livewire-Navigate' => '1'])
        ->assertOk()
        ->assertSee('location.replace("http:\/\/localhost\/dashboard")', false);

    expect($this->portalQuery($this->get('dashboard'))['prompt'])->toBe('none');
});

it('tells Livewire the session ended instead of redirecting it', function () {
    $this->signIn(['idle_timeout' => 1800]);
    $this->travel(31)->minutes();

    $this->post('notes', [], ['X-Livewire' => '1'])->assertStatus(419);
});

it('sends a Livewire SPA visit to sign in again with a full page visit', function () {
    $this->signIn(['idle_timeout' => 1800]);
    $this->travel(31)->minutes();

    $this->get('dashboard', ['X-Livewire-Navigate' => '1'])
        ->assertOk()
        ->assertSee('location.replace("http:\/\/localhost\/auth\/sso\/login")', false);
    $this->assertGuest();
});

it('keeps the session when the portal is down', function () {
    $this->signIn(['access_check_interval' => 600]);
    $this->travel(11)->minutes();

    $this->portalDown = true;

    $this->get('dashboard')->assertOk();
});

it('handles each answer to the silent check', function (string $error, int|string $expected, bool $signedIn) {
    $this->signIn(['access_check_interval' => 600]);
    $this->travel(11)->minutes();
    $state = $this->portalQuery($this->get('dashboard'))['state'];

    $response = $this->get('auth/sso/callback?'.http_build_query(['error' => $error, 'state' => $state]));

    is_int($expected) ? $response->assertStatus($expected) : $response->assertRedirectContains($expected);
    expect(auth()->check())->toBe($signedIn);
})->with([
    'access removed' => ['access_denied', 403, false],
    'portal session gone' => ['login_required', 'https://portal.test/oauth/authorize', false],
    'WorkOS down' => ['temporarily_unavailable', 'http://localhost/dashboard', true],
]);

it('renews the check after a silent sign-in succeeds', function () {
    $this->signIn(['access_check_interval' => 600]);
    $this->travel(11)->minutes();
    $this->get('dashboard');

    $this->signIn(['access_check_interval' => 600])->assertRedirect('http://localhost/dashboard');

    $this->get('dashboard')->assertOk();
});

it('tells the app when the portal revokes or restores someone, and ends their sessions', function () {
    Event::fake([StaffRevoked::class, StaffRestored::class]);
    $this->signIn();

    $this->post('auth/sso/backchannel-logout', ['logout_token' => $this->logoutToken(['sid' => null, 'revoked' => true])])->assertOk();

    Event::assertDispatched(StaffRevoked::class, fn (StaffRevoked $event) => $event->user->email === 'aina@example.com');
    $this->get('dashboard')->assertRedirect('http://localhost/auth/sso/login');

    $this->post('auth/sso/backchannel-logout', ['logout_token' => $this->logoutToken(['sid' => null, 'revoked' => false, 'jti' => 'logout-2'])])->assertOk();

    Event::assertDispatched(StaffRestored::class);
    $this->assertFalse(Cache::has(Sso::revokedKey('staff-uuid-1')));
});

it('rejects a logout token with neither a session nor a revoke', function () {
    $this->post('auth/sso/backchannel-logout', ['logout_token' => $this->logoutToken(['sid' => null])])->assertStatus(400);
});
