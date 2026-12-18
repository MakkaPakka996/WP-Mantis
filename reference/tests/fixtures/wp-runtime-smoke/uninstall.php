<?php
/** Cleanup for the isolated runtime test fixture. */
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}
delete_option('wp_mantis_runtime_message');
