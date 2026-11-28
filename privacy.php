<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

render_header('Privacy Notice', 'privacy', true);
?>
<section class="panel-page">
  <h1>Privacy Notice</h1>
  <p><?= e(SYSTEM_NAME) ?> collects personal information to create tailor accounts, protect those accounts, and provide made-to-measure services.</p>
  <h2>What we collect</h2>
  <ul>
    <li>Identity details: ID number, name, birthdate, address, email, and username.</li>
    <li>Atelier details: contact number, specialization, date joined, and fabric notes.</li>
    <li>Security data: hashed passwords, hashed authentication answers, one-time PIN records, login activity, and IP address.</li>
  </ul>
  <h2>Why we collect it</h2>
  <p>We use this information to register and authenticate users, recover accounts, detect suspicious activity, and fulfill tailoring work.</p>
  <h2>How we protect it</h2>
  <p>Passwords, one-time PINs, and security answers are hashed. Sensitive identification data is encrypted at rest with AES-256. Access to security logs is limited to administrators. You may request access or correction of your data through the atelier administrator.</p>
  <h2>Storage and retention</h2>
  <p>We retain account records while the account remains active and for one year after account closure, unless a longer period is required by law or for security investigation. Password history, security records, and activity logs are retained for security and audit purposes.</p>
  <h2>Contact information</h2>
  <p>For privacy requests or questions, contact the system administrator at <a href="mailto:abocaugustin@gmail.com">abocaugustin@gmail.com</a>.</p>
  <p>By checking the consent box on registration, you agree to this notice under the Data Privacy Act of 2012 (RA 10173). We store the date and time of your consent.</p>
  <p><a class="btn btn-primary" href="register.php">Return to registration</a></p>
</section>
<?php
render_footer();
