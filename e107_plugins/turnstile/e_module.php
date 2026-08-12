<?php
/*
* Turnstile Captcha for e107 - PRODUCTION (Honeypot invisibile + Timing 3s)
*/
if (!defined('e107_INIT'))
{
    exit;
}

// =====================================================================
// IL MURO DI CEMENTO: Blocco immediato se il campo esca è compilato
// =====================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['ts_hp_field']))
{
    // Il bot ha compilato il campo nascosto. Uccidiamo la richiesta subito.
    header('HTTP/1.1 403 Forbidden');
    exit('Accesso negato. Spam rilevato.');
}
// =====================================================================

if (e107::pref('turnstile', 'active'))
{
    class e107turnstile
    {
        static function hiddenForCurrentUser()
        {
            return USER && e107::pref('turnstile', 'hidefrommembers');
        }

        static function blank()
        {
            return '';
        }

        static function input()
        {
            if (self::hiddenForCurrentUser())
            {
                return '';
            }

            $sitekey = e107::getParser()->toAttribute(e107::pref('turnstile', 'sitekey'));

            // 1. CAMPO HONEYPOT (Completamente invisibile agli umani)
            $honeypot = '<div style="position:absolute;left:-9999px;top:-9999px;" aria-hidden="true">'
                      . '<label for="ts_hp_field">Leave this empty</label>'
                      . '<input type="text" name="ts_hp_field" id="ts_hp_field" value="" autocomplete="off" tabindex="-1">'
                      . '</div>';

            // 2. CAMPO TIMING (Registra quando la pagina è stata caricata)
            $timing = '<input type="hidden" name="ts_form_time" value="' . time() . '">';

            return $honeypot . $timing . '<div class="cf-turnstile" data-sitekey="' . $sitekey . '"></div>';
        }

        static function hiddeninput()
        {
            return '';
        }

        static function verify($code = null, $other = null)
        {
            if ($_SERVER['REQUEST_METHOD'] !== 'POST') return false;
            if (self::hiddenForCurrentUser()) return true;

            // Controllo Timing (Opzionale ma utile contro i bot ultra-veloci)
            if (isset($_POST['ts_form_time']) && is_numeric($_POST['ts_form_time']))
            {
                $elapsed = time() - (int)$_POST['ts_form_time'];
                if ($elapsed < 3)
                {
                    header('HTTP/1.1 403 Forbidden');
                    exit('Accesso negato. Spam rilevato.');
                }
            }

            // Controllo Turnstile Cloudflare
            $secretKey = e107::pref('turnstile', 'secretkey');
            $token = isset($_POST['cf-turnstile-response']) ? $_POST['cf-turnstile-response'] : '';

            if (empty($secretKey) || empty($token) || !is_string($token)) return false;

            $url = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
            $data = array(
                'secret'   => $secretKey,
                'response' => $token,
                'remoteip' => e107::getIPHandler()->getIP(false),
            );

            $result = self::request($url, $data);
            if ($result === false) return false;

            $response = json_decode($result, true);
            return !empty($response['success']);
        }

        static function request($url, $data)
        {
            if (function_exists('curl_init'))
            {
                $ch = curl_init($url);
                curl_setopt_array($ch, array(
                    CURLOPT_POST           => true,
                    CURLOPT_POSTFIELDS     => http_build_query($data),
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_TIMEOUT        => 10,
                    CURLOPT_CONNECTTIMEOUT => 5,
                ));
                $result = curl_exec($ch);
                curl_close($ch);
                return $result;
            }
            $options = array(
                'http' => array(
                    'header'  => "Content-type: application/x-www-form-urlencoded\r\n",
                    'method'  => 'POST',
                    'content' => http_build_query($data),
                    'timeout' => 10,
                ),
            );
            return @file_get_contents($url, false, stream_context_create($options));
        }

        static function invalid($code = null, $other = null)
        {
            if (self::verify($code, $other)) return false;
            return defined('LAN_INVALID_CODE') ? LAN_INVALID_CODE : 'Verifica di sicurezza fallita.';
        }
    }

    /* Sostituisce il captcha originale di e107 */
    e107::getOverride()->replace('secure_image::r_image',     'e107turnstile::input');
    e107::getOverride()->replace('secure_image::renderInput', 'e107turnstile::hiddeninput');
    e107::getOverride()->replace('secure_image::invalidCode', 'e107turnstile::invalid');
    e107::getOverride()->replace('secure_image::renderLabel', 'e107turnstile::blank');
    e107::getOverride()->replace('secure_image::verify_code', 'e107turnstile::verify');
}
