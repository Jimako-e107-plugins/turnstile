<?php
/*
* Turnstile Captcha for e107 - PRODUCTION
* Tutti i controlli avvengono qui, prima che il plugin Contattaci processi il form.
*/
if (!defined('e107_INIT'))
{
    exit;
}

// =====================================================================
// 1. CARICAMENTO LINGUA MANUALE (bypassa la cache di e107)
// =====================================================================
global $turnstile_lan;
$turnstile_lan = array();

$lang_file = e_PLUGIN . 'turnstile/languages/' . e_LANGUAGE . '.php';
if (is_readable($lang_file)) {
    $ret = include($lang_file);
    if (is_array($ret)) {
        $turnstile_lan = $ret;
    }
}

// Fallback a English se il file della lingua corrente non ha caricato nulla
if (empty($turnstile_lan) && e_LANGUAGE !== 'English') {
    $lang_file = e_PLUGIN . 'turnstile/languages/English.php';
    if (is_readable($lang_file)) {
        $ret = include($lang_file);
        if (is_array($ret)) {
            $turnstile_lan = $ret;
        }
    }
}

function get_turnstile_lan($key, $default) {
    global $turnstile_lan;
    return isset($turnstile_lan[$key]) ? $turnstile_lan[$key] : $default;
}
// =====================================================================


// =====================================================================
// 2. MURO DI CEMENTO: Controlli prima dell'elaborazione
// =====================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST')
{
    // CONTROLLO 1: HONEYPOT
    if (!empty($_POST['ts_hp_field']))
    {
        $msg = get_turnstile_lan('ERR_SPAM', 'Accesso negato. Spam rilevato.');
        echo "<!DOCTYPE html><html><head><meta charset='utf-8'><script>alert('" . addslashes($msg) . "'); window.history.back();</script></head><body></body></html>";
        exit;
    }

    // CONTROLLO 2: TIMING (5 secondi)
    if (isset($_POST['ts_form_time']) && is_numeric($_POST['ts_form_time']))
    {
        $elapsed = time() - (int)$_POST['ts_form_time'];
        if ($elapsed < 5)
        {
            $msg = get_turnstile_lan('ERR_SPEED', 'Accesso negato. Troppo veloce.');
            echo "<!DOCTYPE html><html><head><meta charset='utf-8'><script>alert('" . addslashes($msg) . "'); window.history.back();</script></head><body></body></html>";
            exit;
        }
    }

    // CONTROLLO 3: DOMANDA MATEMATICA
    if (isset($_POST['math_num1']) && isset($_POST['math_num2']))
    {
        $expected = (int)$_POST['math_num1'] + (int)$_POST['math_num2'];
        $answer = isset($_POST['math_answer']) ? (int)$_POST['math_answer'] : -999;
        
        if ($answer !== $expected)
        {
            $msg = get_turnstile_lan('ERR_MATH', 'Calcolo errato. Per favore riprova.');
            echo "<!DOCTYPE html><html><head><meta charset='utf-8'><script>alert('" . addslashes($msg) . "'); window.history.back();</script></head><body></body></html>";
            exit;
        }
    }

    // =====================================================================
    // 3. PULIZIA DEL $_POST
    // Rimuoviamo i campi anti-spam in modo che non finiscano nella mail
    // =====================================================================
    unset($_POST['ts_hp_field']);
    unset($_POST['ts_form_time']);
    unset($_POST['math_answer']);
    unset($_POST['math_num1']);
    unset($_POST['math_num2']);
    
    if (isset($_POST['cf-turnstile-response'])) {
        unset($_POST['cf-turnstile-response']);
    }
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

            // A. CAMPO HONEYPOT (Invisibile)
            $honeypot = '<div style="position:absolute;left:-9999px;top:-9999px;" aria-hidden="true">'
                      . '<label for="ts_hp_field">Leave this empty</label>'
                      . '<input type="text" name="ts_hp_field" id="ts_hp_field" value="" autocomplete="off" tabindex="-1">'
                      . '</div>';

            // B. CAMPO TIMING
            $timing = '<input type="hidden" name="ts_form_time" value="' . time() . '">';

            // C. DOMANDA MATEMATICA
            $num1 = rand(1, 9);
            $num2 = rand(1, 9);
            $math_q = get_turnstile_lan('MATH_QUESTION', 'Domanda di sicurezza: Quanto fa');
            
            $math_html = '<div class="control-group form-group mb-3" style="margin-top:15px;">'
                       . '<label for="math_answer" style="font-weight:bold;">🛡️ ' . $math_q . ' ' . $num1 . ' + ' . $num2 . '?</label>'
                       . '<input type="number" name="math_answer" id="math_answer" required="required" class="tbox form-control" style="max-width:150px; margin-top:5px;">'
                       . '<input type="hidden" name="math_num1" value="' . $num1 . '">'
                       . '<input type="hidden" name="math_num2" value="' . $num2 . '">'
                       . '</div>';

            return $honeypot . $timing . $math_html . '<div class="cf-turnstile" data-sitekey="' . $sitekey . '"></div>';
        }

        static function hiddeninput()
        {
            return '';
        }

        static function verify($code = null, $other = null)
        {
            if ($_SERVER['REQUEST_METHOD'] !== 'POST')
            {
                return false;
            }

            if (self::hiddenForCurrentUser())
            {
                return true;
            }

            $secretKey = e107::pref('turnstile', 'secretkey');
            $token = isset($_POST['cf-turnstile-response']) ? $_POST['cf-turnstile-response'] : '';

            if (empty($secretKey) || empty($token) || !is_string($token))
            {
                return false;
            }

            $url = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
            $client_ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['REMOTE_ADDR'];

            $data = array(
                'secret'   => $secretKey,
                'response' => $token,
                'remoteip' => $client_ip
            );

            $result = self::request($url, $data);

            if ($result === false)
            {
                e107::getLog()->add('Turnstile verification request failed',
                    'Could not reach the Cloudflare siteverify endpoint.',
                    E_LOG_WARNING, 'TURNSTILE_01');
                return false;
            }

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
            if (self::verify($code, $other))
            {
                return false;
            }
            return get_turnstile_lan('INVALID', 'Verifica di sicurezza fallita.');
        }
    }

    /* Sostituisce il captcha originale di e107 */
    e107::getOverride()->replace('secure_image::r_image',     'e107turnstile::input');
    e107::getOverride()->replace('secure_image::renderInput', 'e107turnstile::hiddeninput');
    e107::getOverride()->replace('secure_image::invalidCode', 'e107turnstile::invalid');
    e107::getOverride()->replace('secure_image::renderLabel', 'e107turnstile::blank');
    e107::getOverride()->replace('secure_image::verify_code', 'e107turnstile::verify');
}
