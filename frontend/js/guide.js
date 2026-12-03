/* Safety guide: "spot the risky link" exercise */
(function(){document.querySelectorAll('.quiz .q').forEach(q=>{q.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{if(q.classList.contains('done'))return;
 const right=b.dataset.a===q.dataset.answer;q.classList.add('done',right?'right':'wrong');q.querySelector('.fb').textContent=(right?'Correct. ':'Not quite. ')+q.dataset.why;
 const n=document.querySelectorAll('.quiz .q.done').length,ok=document.querySelectorAll('.quiz .q.right').length,t=document.querySelectorAll('.quiz .q').length;
 document.getElementById('quizScore').textContent=ok+' of '+n+' correct'+(n===t?'. Exercise finished.':'')}))})})();
