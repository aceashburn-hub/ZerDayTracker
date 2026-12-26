const $ = id => document.getElementById(id);
$('signin').addEventListener('submit', async e => {
  e.preventDefault();
  $('problem').textContent = '';
  try {
    const response = await fetch('api/signin', { method: 'POST', headers: { 'content-type': 'application/json', 'x-tracker': '1' }, body: JSON.stringify({ password: $('password').value }) });
    if (response.ok) { location.href = './'; return; }
    $('problem').textContent = (await response.json()).error;
  } catch { $('problem').textContent = 'The server did not answer. It may be waking up, so try again in a minute.'; }
  $('password').select();
});
