<?php
/**
 * Plugin Name: WP-Mantis Read-Only Runtime Oracle (Sandbox QA Only)
 * Description: Strictly observational MU-plugin for isolated WP-Mantis QA containers.
 *              Records sanitized WordPress hook telemetry correlated by X-Mantis-Nonce
 *              without altering WordPress behavior or modifying plugin source files.
 */

if (!defined('ABSPATH')) {
    return;
}

if (!function_exists('wp_mantis_oracle_nonce')) {
    function wp_mantis_oracle_nonce() {
        $raw = '';
        if (!empty($_SERVER['HTTP_X_MANTIS_NONCE']) && is_string($_SERVER['HTTP_X_MANTIS_NONCE'])) {
            $raw = trim($_SERVER['HTTP_X_MANTIS_NONCE']);
        }
        if ($raw === '' || !preg_match('/^[a-f0-9]{16,64}$/i', $raw)) {
            return '';
        }
        return strtolower($raw);
    }
}

if (!function_exists('wp_mantis_oracle_log_path')) {
    function wp_mantis_oracle_log_path() {
        $env = getenv('WP_MANTIS_ORACLE_LOG');
        if (is_string($env) && $env !== '') {
            return $env;
        }
        return rtrim(ABSPATH, '/\\') . '/workspace/.mantis_wp_oracle.jsonl';
    }
}

if (!function_exists('wp_mantis_oracle_plugin_frames')) {
    function wp_mantis_oracle_plugin_frames() {
        $frames = array();
        $plugin_dir = defined('WP_PLUGIN_DIR') ? str_replace('\\', '/', rtrim(WP_PLUGIN_DIR, '/\\')) . '/' : '';
        $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 48);
        foreach ($trace as $entry) {
            $file = isset($entry['file']) ? str_replace('\\', '/', (string) $entry['file']) : '';
            if ($plugin_dir !== '' && strpos($file, $plugin_dir) === 0) {
                $rel = substr($file, strlen($plugin_dir));
                $fn = isset($entry['function']) ? (string) $entry['function'] : '';
                if (!empty($entry['class'])) {
                    $fn = $entry['class'] . '::' . $fn;
                }
                if ($fn !== '') {
                    $frames[] = array(
                        'file' => $rel,
                        'line' => isset($entry['line']) ? (int) $entry['line'] : 0,
                        'symbol' => $fn,
                    );
                }
            }
            if (count($frames) >= 16) {
                break;
            }
        }
        return $frames;
    }
}

if (!function_exists('wp_mantis_oracle_fatal_plugin_frames')) {
    function wp_mantis_oracle_fatal_plugin_frames($err) {
        $frames = array();
        $plugin_dir = defined('WP_PLUGIN_DIR') ? str_replace('\\', '/', rtrim(WP_PLUGIN_DIR, '/\\')) . '/' : '';
        if ($plugin_dir === '' || !is_array($err)) {
            return $frames;
        }
        $seen = array();
        $err_file = isset($err['file']) ? str_replace('\\', '/', (string) $err['file']) : '';
        $err_line = isset($err['line']) ? (int) $err['line'] : 0;
        $msg = isset($err['message']) ? (string) $err['message'] : '';

        if ($err_file !== '' && strpos($err_file, $plugin_dir) === 0) {
            $rel = substr($err_file, strlen($plugin_dir));
            $sym = basename($rel);
            if ($msg !== '' && preg_match('/^Uncaught\s+\S+:\s*([A-Za-z0-9_\\\\]+(?:::[A-Za-z0-9_]+|->[A-Za-z0-9_]+)?)\s*\(/', $msg, $um)) {
                $sym = str_replace('->', '::', $um[1]);
            }
            $key = $rel . ':' . $err_line . ':' . $sym;
            $seen[$key] = true;
            $frames[] = array(
                'file' => $rel,
                'line' => $err_line,
                'symbol' => $sym,
            );
        }

        if ($msg !== '' && preg_match_all('/#\d+\s+([^\r\n(]+)\((\d+)\):\s*([A-Za-z0-9_\\\\{}]+(?:::[A-Za-z0-9_]+|->[A-Za-z0-9_]+)?)\s*\(/', $msg, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $fp = str_replace('\\', '/', trim($m[1]));
                if (strpos($fp, $plugin_dir) !== 0) {
                    continue;
                }
                $rel = substr($fp, strlen($plugin_dir));
                $ln = (int) $m[2];
                $sym = str_replace('->', '::', trim($m[3]));
                if ($sym === '') {
                    continue;
                }
                $key = $rel . ':' . $ln . ':' . $sym;
                if (isset($seen[$key])) {
                    continue;
                }
                $seen[$key] = true;
                $frames[] = array(
                    'file' => $rel,
                    'line' => $ln,
                    'symbol' => $sym,
                );
                if (count($frames) >= 16) {
                    break;
                }
            }
        }
        return $frames;
    }
}

if (!function_exists('wp_mantis_oracle_emit')) {
    function wp_mantis_oracle_emit($event_type, $hook, $target_key = '', $extra_frames = array()) {
        $nonce = wp_mantis_oracle_nonce();
        if ($nonce === '') {
            return;
        }
        $log_path = wp_mantis_oracle_log_path();
        $dir = dirname($log_path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        if (is_link($log_path)) {
            return;
        }
        $user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        $roles = array();
        if ($user_id > 0 && function_exists('wp_get_current_user')) {
            $u = wp_get_current_user();
            if ($u && is_array($u->roles)) {
                $roles = array_values(array_map('strval', $u->roles));
            }
        }
        $uri = isset($_SERVER['REQUEST_URI']) ? substr((string) $_SERVER['REQUEST_URI'], 0, 240) : '';
        $plugin_frames = wp_mantis_oracle_plugin_frames();
        if (is_array($extra_frames) && !empty($extra_frames)) {
            $plugin_frames = array_slice(array_merge($extra_frames, $plugin_frames), 0, 16);
        }
        $record = array(
            'schema' => 'wp-mantis-oracle/v1',
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'nonce' => $nonce,
            'event_type' => (string) $event_type,
            'hook' => (string) $hook,
            'target_key' => substr((string) $target_key, 0, 160),
            'actor_user_id' => $user_id,
            'actor_roles' => $roles,
            'request_uri' => $uri,
            'plugin_frames' => $plugin_frames,
        );
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
        $line = function_exists('wp_json_encode') ? wp_json_encode($record, $flags) : json_encode($record, $flags);
        if (is_string($line) && $line !== '') {
            @file_put_contents($log_path, $line . "\n", FILE_APPEND | LOCK_EX);
        }
    }
}

if (!function_exists('wp_mantis_oracle_is_core_noise_option')) {
    function wp_mantis_oracle_is_core_noise_option($option_name) {
        $opt = (string) $option_name;
        return strpos($opt, '_transient_') === 0
            || strpos($opt, '_site_transient_') === 0
            || $opt === 'cron'
            || $opt === 'doing_cron';
    }
}

add_action('updated_option', function ($option_name) {
    $opt = (string) $option_name;
    if (wp_mantis_oracle_is_core_noise_option($opt) && empty(wp_mantis_oracle_plugin_frames())) {
        return;
    }
    wp_mantis_oracle_emit('option_updated', 'updated_option', $opt);
}, 99, 1);

add_action('added_option', function ($option_name) {
    $opt = (string) $option_name;
    if (wp_mantis_oracle_is_core_noise_option($opt) && empty(wp_mantis_oracle_plugin_frames())) {
        return;
    }
    wp_mantis_oracle_emit('option_added', 'added_option', $opt);
}, 99, 1);

add_action('set_user_role', function ($user_id, $role) {
    wp_mantis_oracle_emit('role_changed', 'set_user_role', 'user:' . (int) $user_id . '->' . (string) $role);
}, 99, 2);

add_filter('wp_handle_upload', function ($upload) {
    $file = is_array($upload) && isset($upload['file']) ? basename((string) $upload['file']) : '';
    wp_mantis_oracle_emit('file_uploaded', 'wp_handle_upload', $file);
    return $upload;
}, 99, 1);

add_action('wp_insert_post', function ($post_id) {
    wp_mantis_oracle_emit('post_inserted', 'wp_insert_post', 'post:' . (int) $post_id);
}, 99, 1);

add_filter('rest_post_dispatch', function ($result, $server, $request) {
    $route = (is_object($request) && method_exists($request, 'get_route')) ? (string) $request->get_route() : '';
    wp_mantis_oracle_emit('rest_dispatch', 'rest_post_dispatch', $route);
    return $result;
}, 99, 3);

add_action('admin_init', function () {
    if (defined('DOING_AJAX') && DOING_AJAX && !empty($_REQUEST['action'])) {
        wp_mantis_oracle_emit('ajax_dispatch', 'admin_init:ajax', sanitize_key((string) $_REQUEST['action']));
    }
}, 99);

add_action('before_delete_post', function ($post_id) {
    wp_mantis_oracle_emit('post_deleted', 'before_delete_post', 'post:' . (int) $post_id);
}, 99, 1);

add_action('delete_attachment', function ($post_id) {
    wp_mantis_oracle_emit('post_deleted', 'delete_attachment', 'attachment:' . (int) $post_id);
}, 99, 1);

add_filter('wp_mail', function ($args) {
    $to = is_array($args) && isset($args['to']) ? $args['to'] : '';
    $to_count = is_array($to) ? count($to) : (trim((string) $to) !== '' ? 1 : 0);
    $subject = is_array($args) && isset($args['subject']) ? (string) $args['subject'] : '';
    wp_mantis_oracle_emit('mail_dispatched', 'wp_mail', 'to_count:' . $to_count . ';subj_len:' . strlen($subject));
    return $args;
}, 99, 1);

register_shutdown_function(function () {
    if (wp_mantis_oracle_nonce() === '') {
        return;
    }
    $err = error_get_last();
    if (!is_array($err) || empty($err['type'])) {
        return;
    }
    $fatal_mask = E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR | E_RECOVERABLE_ERROR;
    if (($err['type'] & $fatal_mask) === 0) {
        return;
    }
    $raw_file = isset($err['file']) ? str_replace('\\', '/', (string) $err['file']) : '';
    $plugin_dir = defined('WP_PLUGIN_DIR') ? str_replace('\\', '/', rtrim(WP_PLUGIN_DIR, '/\\')) . '/' : '';
    if ($plugin_dir !== '' && $raw_file !== '' && strpos($raw_file, $plugin_dir) === 0) {
        $file_label = substr($raw_file, strlen($plugin_dir));
    } else {
        $file_label = $raw_file !== '' ? basename($raw_file) : 'unknown';
    }
    $line = isset($err['line']) ? (int) $err['line'] : 0;
    $fatal_frames = wp_mantis_oracle_fatal_plugin_frames($err);
    wp_mantis_oracle_emit('php_fatal_error', 'shutdown:fatal', $file_label . ':' . $line, $fatal_frames);
});
