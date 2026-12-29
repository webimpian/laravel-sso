<?php

$encode = fn (string $bytes) => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');

dataset('broken tokens', [
    'an empty signature' => [[], ''],
    'a one-byte signature' => [[], 'x'],
    'an all-zero signature' => [[], str_repeat("\0", 64)],
    'a signature that is noise' => [[], str_repeat('x', 64)],
    'an algorithm that is a list' => [['alg' => ['ES256']], str_repeat('x', 64)],
    'a key id that is a list' => [['kid' => ['key-1']], str_repeat('x', 64)],
]);

it('refuses a broken token without an error', function (string $path, string $field, array $header, string $signature) use ($encode) {
    config(['sso.staff.enabled' => true]);

    $token = implode('.', [
        $encode(json_encode(['typ' => 'staff+jwt', 'alg' => 'ES256', 'kid' => 'key-1', ...$header])),
        $encode(json_encode(['iss' => self::ISSUER, 'aud' => 'app-client', 'iat' => time(), 'exp' => time() + 60, 'jti' => 'broken-1', 'action' => 'levels'])),
        $encode($signature),
    ]);

    $this->post($path, [$field => $token])->assertStatus(400)->assertExactJson(['error' => 'invalid_request']);
})->with([
    'staff notice' => ['auth/sso/staff', 'staff_token'],
    'back-channel logout' => ['auth/sso/backchannel-logout', 'logout_token'],
])->with('broken tokens');
