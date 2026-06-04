(function(){
  'use strict';
  var input=document.getElementById('mediaInput'),
      preview=document.getElementById('preview'),
      previewImg=document.getElementById('previewImg'),
      videoInfo=document.getElementById('videoInfo'),
      videoName=document.getElementById('videoName'),
      fileName=document.getElementById('fileName'),
      submitBtn=document.getElementById('submitBtn'),
      dropZone=document.getElementById('dropZone'),
      clearBtn=document.getElementById('clearBtn'),
      form=document.getElementById('uploadForm'),
      loading=document.getElementById('loading'),
      loadingMsg=document.getElementById('loadingMsg');
  if(!input) return;
  var VIDEO_EXTS=['mp4','avi','mov','mkv','webm'];
  function isVideo(name){ return VIDEO_EXTS.some(function(e){ return name.toLowerCase().endsWith('.'+e); }); }
  function showPreview(file){
    var reader=new FileReader();
    var vid=isVideo(file.name);
    reader.onload=function(e){
      if(vid){
        previewImg.style.display='none';
        videoInfo.style.display='block';
        videoName.textContent=file.name;
        if(loadingMsg) loadingMsg.textContent='Extracting and analysing video frames…';
      } else {
        previewImg.src=e.target.result;
        previewImg.style.display='block';
        videoInfo.style.display='none';
        if(loadingMsg) loadingMsg.textContent='Analysing image with CNN model…';
      }
      fileName.textContent=file.name+' ('+( file.size/1024).toFixed(1)+' KB)';
      preview.classList.remove('d-none');
      dropZone.classList.add('d-none');
      if(submitBtn) submitBtn.disabled=false;
    };
    reader.readAsDataURL(file);
  }
  input.addEventListener('change',function(){ if(input.files[0]) showPreview(input.files[0]); });
  if(clearBtn) clearBtn.addEventListener('click',function(){
    input.value=''; preview.classList.add('d-none'); dropZone.classList.remove('d-none');
    if(submitBtn) submitBtn.disabled=true;
  });
  if(dropZone){
    ['dragenter','dragover'].forEach(function(e){ dropZone.addEventListener(e,function(ev){ ev.preventDefault(); dropZone.classList.add('dragover'); }); });
    ['dragleave','drop'].forEach(function(e){ dropZone.addEventListener(e,function(ev){ ev.preventDefault(); dropZone.classList.remove('dragover'); }); });
    dropZone.addEventListener('drop',function(e){
      var f=e.dataTransfer.files[0];
      if(f){ var dt=new DataTransfer(); dt.items.add(f); input.files=dt.files; showPreview(f); }
    });
  }
  if(form){ form.addEventListener('submit',function(){
    if(loading) loading.classList.remove('d-none');
    if(submitBtn) submitBtn.disabled=true;
    if(preview) preview.style.opacity='0.5';
  }); }
})();
