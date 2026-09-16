<?php
/**
 * Plugin Name: fixplesk Agent
 * Description: Read-only, authenticated diagnostic metadata for the fixplesk Python package.
 * Version: 0.3.0
 * Requires at least: 5.6
 * Requires PHP: 7.4
 * License: GPL-2.0-or-later
 * Text Domain: fixplesk-agent
 */

if (!defined('ABSPATH')) {
    exit;
}

/** Native WordPress authentication must run before this capability check. */
function fixplesk_agent_permissions() {
    if (!is_ssl()) {
        return new WP_Error('fixplesk_https_required', 'HTTPS is required.', array('status' => 403));
    }
    if (!current_user_can('manage_options')) {
        return new WP_Error('fixplesk_forbidden', 'Administrator capability is required.', array('status' => 403));
    }
    // Plugin/theme inventory can describe a shared network: deny ordinary site admins.
    if (is_multisite() && !current_user_can('manage_network_options')) {
        return new WP_Error('fixplesk_network_forbidden', 'Network administrator capability is required.', array('status' => 403));
    }
    return true;
}

function fixplesk_agent_snapshot() {
    // Defense in depth for callers that invoke the callback outside the REST router.
    $allowed = fixplesk_agent_permissions();
    if (is_wp_error($allowed)) {
        return $allowed;
    }
    require_once ABSPATH . 'wp-admin/includes/plugin.php';
    $plugins = array();
    $updates = get_site_transient('update_plugins'); // cached data only; no update check call
    $all_plugins = get_plugins();
    $automatic = (array) get_site_option('auto_update_plugins', array());
    foreach (array_slice($all_plugins, 0, 500, true) as $file => $data) {
        $name = dirname($file) === '.' ? basename($file, '.php') : dirname($file);
        $plugins[] = array(
            'name' => sanitize_text_field($name),
            'title' => sanitize_text_field($data['Name'] ?? ''),
            'version' => sanitize_text_field($data['Version'] ?? ''),
            'status' => is_plugin_active_for_network($file) ? 'active-network' : (is_plugin_active($file) ? 'active' : 'inactive'),
            'update' => !$updates ? 'unknown' : (isset($updates->response[$file]) ? 'available' : 'none'),
            'requires_php' => sanitize_text_field($data['RequiresPHP'] ?? ''),
            'requires_wp' => sanitize_text_field($data['RequiresWP'] ?? ''),
            'auto_update' => in_array($file, $automatic, true),
        );
    }
    $themes = array();
    $all_themes = wp_get_themes();
    $active = get_stylesheet();
    foreach (array_slice($all_themes, 0, 200, true) as $slug => $theme) {
        $themes[] = array(
            'name' => sanitize_text_field($slug),
            'version' => sanitize_text_field($theme->get('Version')),
            'status' => $slug === $active ? 'active' : 'inactive',
            'requires_php' => sanitize_text_field($theme->get('RequiresPHP')),
        );
    }
    global $table_prefix, $wp_db_version;
    $payload = array(
        'schema_version' => 1,
        'agent_version' => '0.3.0',
        'collected_at' => gmdate('c'),
        'wordpress' => array(
            'core_version' => get_bloginfo('version'),
            'php_version' => PHP_VERSION,
            'plugins' => $plugins,
            'themes' => $themes,
            'site_url' => get_option('siteurl'),
            'home_url' => get_option('home'),
            'debug_mode' => defined('WP_DEBUG') && (bool) WP_DEBUG,
            'debug_display' => defined('WP_DEBUG_DISPLAY') && (bool) WP_DEBUG_DISPLAY,
            'multisite' => is_multisite(),
            'blog_id' => get_current_blog_id(),
            'table_prefix' => $table_prefix,
            // WordPress database schema revision, NOT a MySQL version or password.
            'db_version' => (int) $wp_db_version,
            'memory_limit' => defined('WP_MEMORY_LIMIT') ? WP_MEMORY_LIMIT : null,
            'wp_cache' => defined('WP_CACHE') && (bool) WP_CACHE,
            'inventory_truncated' => count($all_plugins) > 500 || count($all_themes) > 200,
        ),
    );
    $response = new WP_REST_Response($payload, 200);
    $response->header('Cache-Control', 'private, no-store, max-age=0');
    $response->header('X-Content-Type-Options', 'nosniff');
    return $response;
}

add_action('rest_api_init', function () {
    register_rest_route('fixplesk/v1', '/snapshot', array(
        'methods' => WP_REST_Server::READABLE,
        'callback' => 'fixplesk_agent_snapshot',
        'permission_callback' => 'fixplesk_agent_permissions',
    ));
});
