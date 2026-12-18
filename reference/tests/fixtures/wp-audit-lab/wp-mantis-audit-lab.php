<?php
/**
 * Plugin Name: WP-Mantis Audit Lab Fixture
 * Description: Intentionally insecure fixture for isolated static-analysis tests only.
 * Version: 0.1.0
 *
 * DO NOT install on a public or production WordPress site. This fixture contains
 * deliberately unsafe request handling, database construction, stored output,
 * dynamic dispatch, and file handling. Tests inspect source only; they do not
 * execute this plugin or send HTTP requests.
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/includes/store.php';

final class WP_Mantis_Audit_Lab_Fixture
{
    public static function init()
    {
        add_action('rest_api_init', [self::class, 'register_routes']);
        add_action('admin_menu', [self::class, 'register_admin_page']);
    }

    public static function register_routes()
    {
        register_rest_route('wp-mantis-lab/v1', '/search', [
            'methods' => 'GET',
            'callback' => [self::class, 'search'],
            'permission_callback' => '__return_true',
        ]);
        register_rest_route('wp-mantis-lab/v1', '/note', [
            'methods' => 'POST',
            'callback' => [self::class, 'save_note'],
            'permission_callback' => '__return_true',
        ]);
        register_rest_route('wp-mantis-lab/v1', '/dispatch', [
            'methods' => 'POST',
            'callback' => [self::class, 'dispatch'],
            'permission_callback' => '__return_true',
        ]);
        register_rest_route('wp-mantis-lab/v1', '/upload', [
            'methods' => 'POST',
            'callback' => [self::class, 'upload'],
            'permission_callback' => '__return_true',
        ]);
    }

    public static function search($request)
    {
        $term = (string) $request->get_param('term');
        return wp_mantis_audit_lab_search_store($term);
    }

    public static function save_note($request)
    {
        $note = (string) $request->get_param('note');
        update_option('wp_mantis_audit_lab_note', $note);
        return ['saved' => true];
    }

    public static function dispatch($request)
    {
        $method = (string) $request->get_param('method');
        return call_user_func([self::class, $method], $request);
    }

    public static function process_payload($request)
    {
        return unserialize((string) $request->get_param('payload'));
    }

    public static function upload($request)
    {
        if (empty($_FILES['fixture'])) {
            return new WP_Error('missing_file', 'No fixture file supplied');
        }
        return wp_handle_upload($_FILES['fixture'], ['test_form' => false]);
    }

    public static function register_admin_page()
    {
        add_menu_page('Audit fixture', 'Audit fixture', 'manage_options', 'wp-mantis-lab', [self::class, 'render_admin']);
    }

    public static function render_admin()
    {
        echo get_option('wp_mantis_audit_lab_note');
    }
}

WP_Mantis_Audit_Lab_Fixture::init();
