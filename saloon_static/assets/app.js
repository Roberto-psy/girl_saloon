function toggleSidebar(){document.querySelector('.sidebar')?.classList.toggle('open')}
function openModal(id){document.getElementById(id)?.classList.add('show')}
function closeModal(id){document.getElementById(id)?.classList.remove('show')}
document.addEventListener('click',e=>{if(e.target.classList.contains('modal'))e.target.classList.remove('show')});
setTimeout(()=>document.querySelectorAll('.alert').forEach(x=>x.style.display='none'),5000);


// Password visibility toggle used by Login and Register forms.
document.addEventListener('click', function (event) {
  const btn = event.target.closest('[data-password-toggle]');
  if (!btn) return;
  const input = document.getElementById(btn.getAttribute('data-password-toggle'));
  if (!input) return;
  const showing = input.type === 'text';
  input.type = showing ? 'password' : 'text';
  btn.textContent = showing ? '👁' : '🙈';
  btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
});
