<?php

function wp_mantis_audit_lab_search_store($term)
{
    global $wpdb;
    $sql = "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_title LIKE '%" . $term . "%'";
    return $wpdb->get_results($sql);
}
