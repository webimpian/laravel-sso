<!DOCTYPE html>
<html>
<body>
<script @if ($nonce = \Illuminate\Support\Facades\Vite::cspNonce()) nonce="{{ $nonce }}" @endif>location.replace(@json($url));</script>
</body>
</html>
