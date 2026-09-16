#!/usr/bin/env bash
set -euo pipefail
wp() { /usr/sbin/runuser --user www-data -- /usr/local/bin/wp --path=/var/www/html --skip-plugins --skip-themes "$@"; }
[[ -f /var/www/html/wp-config.php ]]
# The production LocalRunner intentionally drops inherited secrets. Put these
# SYNTHETIC credentials in this isolated fixture's wp-config rather than weakening it.
wp config set DB_HOST 'database:3306' --type=constant
wp config set DB_NAME wordpress_lab --type=constant
wp config set DB_USER wordpress_lab --type=constant
wp config set DB_PASSWORD LAB_ONLY_DATABASE_PASSWORD --type=constant
chmod 600 /var/www/html/wp-config.php
if ! wp core is-installed; then
  wp core install --url=http://wordpress.test --title='fixplesk isolated laboratory' \
    --admin_user=lab-admin --admin_password=LAB_ONLY_ADMIN_PASSWORD \
    --admin_email=admin@wordpress.test --skip-email
fi
for role in editor subscriber; do
  if ! wp user get "lab-$role" --field=ID; then
    wp user create "lab-$role" "$role@wordpress.test" --role="$role" \
      --user_pass=LAB_ONLY_USER_PASSWORD
  fi
done
mkdir -p /var/www/html/wp-content/plugins/fixplesk-breaker
cat > /var/www/html/wp-content/plugins/fixplesk-breaker/fixplesk-breaker.php <<'PHP'
<?php
/*
Plugin Name: fixplesk synthetic outage fixture
Version: 1.0.0
Description: LAB ONLY. Deliberately returns HTTP 503 on the public front page.
*/
add_action('template_redirect', static function () {
    status_header(503);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'FIXPLESK_SYNTHETIC_OUTAGE';
    exit;
});
PHP
chown -R www-data:www-data /var/www/html/wp-content/plugins/fixplesk-breaker
wp plugin deactivate fixplesk-breaker
wp user list --fields=user_login,roles --format=json
