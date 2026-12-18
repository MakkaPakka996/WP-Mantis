<?php
/**
 * Plugin Name: WP-Mantis Runtime Smoke
 * Description: Functional fixture for isolated WP-Mantis runtime tests.
 * Version: 0.0.1
 * Requires PHP: 7.4
 * License: Apache-2.0
 */

if (!defined('ABSPATH')) {
    exit;
}

function wp_mantis_runtime_activate() {
    add_option('wp_mantis_runtime_message', 'Runtime ready', '', false);
}

register_activation_hook(__FILE__, 'wp_mantis_runtime_activate');

function wp_mantis_runtime_can_manage() {
    return current_user_can('manage_options');
}

function wp_mantis_runtime_health() {
    return rest_ensure_response(array(
        'status' => 'ok',
        'plugin_version' => '0.0.1',
    ));
}

function wp_mantis_runtime_get_settings() {
    return rest_ensure_response(array(
        'message' => get_option('wp_mantis_runtime_message', 'Runtime ready'),
    ));
}

function wp_mantis_runtime_save_settings(WP_REST_Request $request) {
    $message = sanitize_text_field($request->get_param('message'));
    if ($message === '') {
        return new WP_Error('empty_message', 'Message must not be empty.', array('status' => 400));
    }
    update_option('wp_mantis_runtime_message', $message, false);
    return wp_mantis_runtime_get_settings();
}

function wp_mantis_runtime_register_routes() {
    register_rest_route('wp-mantis-runtime/v1', '/health', array(
        'methods' => WP_REST_Server::READABLE,
        'callback' => 'wp_mantis_runtime_health',
        'permission_callback' => '__return_true',
    ));
    register_rest_route('wp-mantis-runtime/v1', '/settings', array(
        array(
            'methods' => WP_REST_Server::READABLE,
            'callback' => 'wp_mantis_runtime_get_settings',
            'permission_callback' => 'wp_mantis_runtime_can_manage',
        ),
        array(
            'methods' => WP_REST_Server::CREATABLE,
            'callback' => 'wp_mantis_runtime_save_settings',
            'permission_callback' => 'wp_mantis_runtime_can_manage',
            'args' => array(
                'message' => array('required' => true, 'type' => 'string', 'maxLength' => 120),
            ),
        ),
    ));
}

add_action('rest_api_init', 'wp_mantis_runtime_register_routes');

function wp_mantis_runtime_shortcode() {
    return '<span class="wp-mantis-runtime-status">'
        . esc_html(get_option('wp_mantis_runtime_message', 'Runtime ready'))
        . '</span>';
}

add_shortcode('wp_mantis_runtime_status', 'wp_mantis_runtime_shortcode');
