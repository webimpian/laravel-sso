<?php

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Webimpian\Sso\Sso;
use Webimpian\Sso\Tests\User;

it('signs in without calling the portal when faked', function () {
    $user = User::create(['name' => 'Aina', 'email' => 'aina@example.com']);
    Sso::fake(['email' => 'aina@example.com']);

    $this->followingRedirects()->get('dashboard')->assertOk()->assertSee('dashboard');

    expect(Auth::id())->toBe($user->id)->and(Sso::check())->toBeTrue();
    Http::assertNothingSent();
});

it('answers activity reports without calling the portal when faked', function () {
    User::create(['name' => 'Aina', 'email' => 'aina@example.com']);
    $portal = Sso::fake(['email' => 'aina@example.com']);
    $this->followingRedirects()->get('dashboard')->assertOk();

    $this->postJson('auth/sso/active')->assertNoContent();

    expect($portal->reported)->toBe(['fake-session']);
    Http::assertNothingSent();
});
