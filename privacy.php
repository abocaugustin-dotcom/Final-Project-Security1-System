<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

render_header('Privacy Notice', 'privacy', true);
?>
<section class="panel-page">
  <h1>Privacy Notice</h1>
  <p>Stitching Atelier collects personal information to create tailor accounts, protect those accounts, and provide made-to-measure services.</p>
  <h2>What we collect</h2>
  <ul>
    <li>Identity details: ID number, name, birthdate, address, email, and username.</li>
    <li>Atelier details: contact number, specialization, date joined, and fabric notes.</li>
    <li>Security data: hashed passwords, hashed authentication answers, OTP records, login activity, and IP address.</li>
  </ul>
  <h2>Why we collect it</h2>
  <p>We use this information to register and authenticate users, recover accounts, detect suspicious activity, and fulfill tailoring work.</p>
  <h2>How we protect it</h2>
  <p>Passwords, OTPs, and security answers are hashed. Sensitive identification data is encrypted at rest with AES-256. Access to security logs is limited to administrators. You may request access or correction of your data through the atelier administrator.</p>
  <p>By checking the consent box on registration, you agree to this notice under the Data Privacy Act of 2012 (RA 10173). We store the date and time of your consent.</p>
  <p><a class="btn btn-primary" href="register.php">Return to registration</a></p>
</section>
<?php
render_footer();
