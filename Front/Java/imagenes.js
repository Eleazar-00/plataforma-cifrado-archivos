// configuración de la API
const API_BASE = 'http://localhost:5299/api/crypto';

// infromación de los algoritmos
const ALGO_INFO = {
  rijndael: { name: 'Rijndael (AES)', tipo: 'simetrico', desc: 'Rijndael (AES) — cifrado simétrico de bloque. Usa la misma clave para encriptar y desencriptar.', keyHint: 'AES requiere clave de 16, 24 o 32 caracteres' },
  tripledes: { name: 'Triple DES', tipo: 'simetrico', desc: 'Triple DES — aplica DES tres veces. Clave de 24 caracteres.', keyHint: '3DES requiere clave de exactamente 24 caracteres' },
  rc2: { name: 'RC2', tipo: 'simetrico', desc: 'RC2 — cifrado de bloque con clave variable (8 a 16 caracteres).', keyHint: 'RC2 requiere clave de 8 a 16 caracteres' },
  rsa: { name: 'RSA', tipo: 'asimetrico', desc: 'RSA — cifrado asimétrico con par de llaves.', keyHint: '' },
  dsa: { name: 'DSA', tipo: 'asimetrico', desc: 'DSA — Firma digital. Firma con llave privada, verifica con pública.', keyHint: '' },
  ecdh: { name: 'ECDH', tipo: 'asimetrico', desc: 'ECDH — Intercambio de claves con Curvas Elípticas.', keyHint: '' }
};

// estado 
let selectedFile = null;
let selectedAlgo = 'rijndael';
let selectedOp = 'encrypt';
let publicKeyFile = null;
let privateKeyFile = null;
let generatedPublicKey = null;
let generatedPrivateKey = null;
let resultBlob = null;
let resultFileName = '';

// elementos 
const imgDropZone = document.getElementById('img-drop-zone');
const imgDropPrompt = document.getElementById('img-drop-prompt');
const imgPreviewContainer = document.getElementById('img-preview-container');
const imgPreview = document.getElementById('img-preview');
const imgFileName = document.getElementById('img-file-name');
const imgFileMeta = document.getElementById('img-file-meta');
const imgInput = document.getElementById('img-input');
const btnRemoveImg = document.getElementById('btn-remove-img');

const tabSimetrico = document.getElementById('tab-simetrico');
const tabAsimetrico = document.getElementById('tab-asimetrico');
const gridSimetrico = document.getElementById('grid-simetrico');
const gridAsimetrico = document.getElementById('grid-asimetrico');
const infoText = document.getElementById('info-text');

const opEncrypt = document.getElementById('op-encrypt');
const opDecrypt = document.getElementById('op-decrypt');

const keySectionSymmetric = document.getElementById('key-section-symmetric');
const keySectionAsymmetric = document.getElementById('key-section-asymmetric');
const inputKey = document.getElementById('input-key');
const keyHint = document.getElementById('key-hint');
const btnTogglePass = document.getElementById('btn-toggle-pass');

const btnGenerateKeys = document.getElementById('btn-generate-keys');
const generatedKeysDiv = document.getElementById('generated-keys');
const btnDownloadPublic = document.getElementById('btn-download-public');
const btnDownloadPrivate = document.getElementById('btn-download-private');

const zonePublicKey = document.getElementById('zone-public-key');
const zonePrivateKey = document.getElementById('zone-private-key');
const inputPublicKey = document.getElementById('input-public-key');
const inputPrivateKey = document.getElementById('input-private-key');
const promptPublic = document.getElementById('prompt-public');
const promptPrivate = document.getElementById('prompt-private');
const namePublic = document.getElementById('name-public');
const namePrivate = document.getElementById('name-private');

const btnExecute = document.getElementById('btn-execute');
const btnExecuteText = document.getElementById('btn-execute-text');
const cardResult = document.getElementById('card-result');
const resultIcon = document.getElementById('result-icon');
const resultMessage = document.getElementById('result-message');
const resultDetails = document.getElementById('result-details');
const btnDownload = document.getElementById('btn-download');

// init
(function init() {
  const params = new URLSearchParams(window.location.search);
  const algoParam = params.get('algo');
  if (algoParam && ALGO_INFO[algoParam]) {
    selectedAlgo = algoParam;
    const info = ALGO_INFO[algoParam];

    // Activar tab correcto directamente
    if (info.tipo === 'asimetrico') {
      tabAsimetrico.classList.add('active');
      tabSimetrico.classList.remove('active');
      gridAsimetrico.classList.remove('hidden');
      gridSimetrico.classList.add('hidden');
    } else {
      tabSimetrico.classList.add('active');
      tabAsimetrico.classList.remove('active');
      gridSimetrico.classList.remove('hidden');
      gridAsimetrico.classList.add('hidden');
    }

    // Seleccionar la tarjeta del algoritmo correcto
    document.querySelectorAll('.algo-card').forEach(c => c.classList.remove('selected'));
    const target = document.getElementById('algo-' + algoParam);
    if (target) target.classList.add('selected');

    updateAlgoInfo();
    updateKeySection();
    updateExecuteButton();
  }
})();

// grag y drop 
imgDropZone.addEventListener('click', () => {
  if (!selectedFile) imgInput.click();
});

imgInput.addEventListener('change', (e) => {
  if (e.target.files.length > 0) handleImage(e.target.files[0]);
});

imgDropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  imgDropZone.classList.add('drag-over');
});

imgDropZone.addEventListener('dragleave', () => {
  imgDropZone.classList.remove('drag-over');
});

imgDropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  imgDropZone.classList.remove('drag-over');
  if (e.dataTransfer.files.length > 0) handleImage(e.dataTransfer.files[0]);
});

function handleImage(file) {
  const isEncryptedFile = file.name.endsWith('.enc') || file.name.endsWith('.sig');

  // Solo validar tipo imagen si estamos encriptando (no desencriptando)
  if (!isEncryptedFile && !file.type.startsWith('image/')) {
    alert('Por favor selecciona un archivo de imagen válido (.png, .jpg, etc.) o un archivo cifrado (.enc)');
    return;
  }

  selectedFile = file;

  if (isEncryptedFile) {
    // Para archivos encriptados: mostrar ícono de candado en vez de preview
    imgPreview.src = '';
    imgPreview.alt = 'Archivo cifrado';
    imgPreview.style.display = 'none';

    // Crear un placeholder visual para archivos .enc
    let encPlaceholder = document.getElementById('enc-placeholder');
    if (!encPlaceholder) {
      encPlaceholder = document.createElement('div');
      encPlaceholder.id = 'enc-placeholder';
      encPlaceholder.style.cssText = 'display:flex;flex-direction:column;align-items:center;justify-content:center;padding:40px;color:#a855f7;font-size:14px;gap:10px;';
      encPlaceholder.innerHTML = '<span style="font-size:64px;"> <img src="../img/candado (1).png" alt="Candado" class="nav-icon"/></span><span>Archivo cifrado listo para desencriptar</span>';
      imgPreview.parentNode.appendChild(encPlaceholder);
    }
    encPlaceholder.style.display = 'flex';

    imgFileMeta.textContent = formatBytes(file.size) + ' · Archivo cifrado';
  } else {
    // Para imágenes normales: mostrar preview
    imgPreview.style.display = '';
    const encPlaceholder = document.getElementById('enc-placeholder');
    if (encPlaceholder) encPlaceholder.style.display = 'none';

    const reader = new FileReader();
    reader.onload = (e) => {
      imgPreview.src = e.target.result;

      const img = new Image();
      img.onload = () => {
        imgFileMeta.textContent = `${formatBytes(file.size)} · ${img.width}×${img.height}px`;
      };
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);

    imgFileMeta.textContent = formatBytes(file.size);
  }

  imgFileName.textContent = file.name;

  imgDropZone.style.display = 'none';
  imgPreviewContainer.classList.remove('hidden');
  updateExecuteButton();
}

btnRemoveImg.addEventListener('click', () => {
  selectedFile = null;
  imgInput.value = '';
  imgPreview.src = '';
  imgPreview.style.display = '';
  const encPlaceholder = document.getElementById('enc-placeholder');
  if (encPlaceholder) encPlaceholder.style.display = 'none';
  imgDropZone.style.display = '';
  imgPreviewContainer.classList.add('hidden');
  updateExecuteButton();
});

// tabs
tabSimetrico.addEventListener('click', () => {
  tabSimetrico.classList.add('active');
  tabAsimetrico.classList.remove('active');
  gridSimetrico.classList.remove('hidden');
  gridAsimetrico.classList.add('hidden');
  selectedAlgo = 'rijndael';
  document.querySelectorAll('.algo-card').forEach(c => c.classList.remove('selected'));
  document.getElementById('algo-rijndael').classList.add('selected');
  updateAlgoInfo();
  updateKeySection();
  updateExecuteButton();
});

tabAsimetrico.addEventListener('click', () => {
  tabAsimetrico.classList.add('active');
  tabSimetrico.classList.remove('active');
  gridAsimetrico.classList.remove('hidden');
  gridSimetrico.classList.add('hidden');
  selectedAlgo = 'rsa';
  document.querySelectorAll('.algo-card').forEach(c => c.classList.remove('selected'));
  document.getElementById('algo-rsa').classList.add('selected');
  updateAlgoInfo();
  updateKeySection();
  updateExecuteButton();
});

// selección de algoritmo
document.querySelectorAll('.algo-card').forEach(card => {
  card.addEventListener('click', () => {
    document.querySelectorAll('.algo-card').forEach(c => c.classList.remove('selected'));
    card.classList.add('selected');
    selectedAlgo = card.dataset.algo;
    updateAlgoInfo();
    updateKeySection();
    updateExecuteButton();
  });
});

function updateAlgoInfo() {
  const info = ALGO_INFO[selectedAlgo];
  infoText.textContent = info.desc;
  if (keyHint) keyHint.textContent = info.keyHint;
}

function updateKeySection() {
  const info = ALGO_INFO[selectedAlgo];
  if (info.tipo === 'simetrico') {
    keySectionSymmetric.classList.remove('hidden');
    keySectionAsymmetric.classList.add('hidden');
  } else {
    keySectionSymmetric.classList.add('hidden');
    keySectionAsymmetric.classList.remove('hidden');
  }

  if (selectedAlgo === 'dsa') {
    opEncrypt.textContent = 'Firmar';
    opDecrypt.textContent = 'Verificar';
  } else {
    opEncrypt.textContent = 'Encriptar';
    opDecrypt.textContent = 'Desencriptar';
  }
}

// operacion
opEncrypt.addEventListener('click', () => {
  opEncrypt.classList.add('active');
  opDecrypt.classList.remove('active');
  selectedOp = 'encrypt';
  updateExecuteButton();
});

opDecrypt.addEventListener('click', () => {
  opDecrypt.classList.add('active');
  opEncrypt.classList.remove('active');
  selectedOp = 'decrypt';
  updateExecuteButton();
});

// password 
btnTogglePass.addEventListener('click', () => {
  const isPassword = inputKey.type === 'password';
  inputKey.type = isPassword ? 'text' : 'password';
  
  if (isPassword){
    // Cuando el texto es vicible mostrar el ojo cerrado
    btnTogglePass.innerHTML = '<img src="../img/ojo.png" alt="Ocultar" class="icono-ojo"/>';
  } else {
    // Cuando el texto es oculto mostrar el ojo abierto
    btnTogglePass.innerHTML = '<img src="../img/esconder.png" alt="Mostrar/Ocultar" class="icono-ojo"/>';
  }
});

// llaves asimétricas
zonePublicKey.addEventListener('click', () => inputPublicKey.click());
zonePrivateKey.addEventListener('click', () => inputPrivateKey.click());

inputPublicKey.addEventListener('change', (e) => {
  if (e.target.files.length > 0) {
    publicKeyFile = e.target.files[0];
    promptPublic.classList.add('hidden');
    namePublic.classList.remove('hidden');
    namePublic.textContent = '✅ ' + publicKeyFile.name;
    zonePublicKey.classList.add('has-file');
    updateExecuteButton();
  }
});

inputPrivateKey.addEventListener('change', (e) => {
  if (e.target.files.length > 0) {
    privateKeyFile = e.target.files[0];
    promptPrivate.classList.add('hidden');
    namePrivate.classList.remove('hidden');
    namePrivate.textContent = ' ' + privateKeyFile.name;
    zonePrivateKey.classList.add('has-file');
    updateExecuteButton();
  }
});

btnGenerateKeys.addEventListener('click', async () => {
  btnGenerateKeys.textContent = 'Generando...';
  btnGenerateKeys.disabled = true;

  try {
    const response = await fetch(`${API_BASE}/generate-keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ algorithm: selectedAlgo })
    });

    if (!response.ok) throw new Error('Error al generar llaves');
    const data = await response.json();
    generatedPublicKey = data.publicKey;
    generatedPrivateKey = data.privateKey;

    generatedKeysDiv.classList.remove('hidden');

    promptPublic.classList.add('hidden');
    namePublic.classList.remove('hidden');
    namePublic.textContent = ' Llave pública generada';
    zonePublicKey.classList.add('has-file');

    promptPrivate.classList.add('hidden');
    namePrivate.classList.remove('hidden');
    namePrivate.textContent = ' Llave privada generada';
    zonePrivateKey.classList.add('has-file');

    updateExecuteButton();
  } catch (err) {
    alert('Error generando llaves: ' + err.message);
  } finally {
    btnGenerateKeys.textContent = ' Generar nuevas llaves XML';
    btnGenerateKeys.disabled = false;
  }
});

btnDownloadPublic.addEventListener('click', () => {
  if (generatedPublicKey) downloadText(generatedPublicKey, `${selectedAlgo}_llave_publica.xml`);
});

btnDownloadPrivate.addEventListener('click', () => {
  if (generatedPrivateKey) downloadText(generatedPrivateKey, `${selectedAlgo}_llave_privada.xml`);
});

// actualizar el botón de ejecutar
function updateExecuteButton() {
  const info = ALGO_INFO[selectedAlgo];
  let canExecute = !!selectedFile;

  if (info.tipo === 'asimetrico') {
    const hasPublic = publicKeyFile || generatedPublicKey;
    const hasPrivate = privateKeyFile || generatedPrivateKey;
    if (selectedOp === 'encrypt') {
      canExecute = canExecute && hasPublic;
    } else {
      canExecute = canExecute && hasPrivate;
    }
  }

  btnExecute.disabled = !canExecute;

  if (selectedAlgo === 'dsa') {
    btnExecuteText.textContent = selectedOp === 'encrypt' ? 'Firmar imagen' : 'Verificar firma';
  } else {
    btnExecuteText.textContent = selectedOp === 'encrypt' ? 'Encriptar imagen' : 'Desencriptar imagen';
  }
}

inputKey.addEventListener('input', updateExecuteButton);

// ejecutar operación
btnExecute.addEventListener('click', async () => {
  if (!selectedFile) return;

  const info = ALGO_INFO[selectedAlgo];
  btnExecute.classList.add('loading');
  btnExecuteText.textContent = 'Procesando...';
  cardResult.classList.add('hidden');

  try {
    const formData = new FormData();
    formData.append('file', selectedFile);
    formData.append('algorithm', selectedAlgo);
    formData.append('operation', selectedOp);

    if (info.tipo === 'simetrico') {
      formData.append('key', inputKey.value);
    } else {
      if (publicKeyFile) formData.append('publicKeyFile', publicKeyFile);
      else if (generatedPublicKey) formData.append('publicKey', generatedPublicKey);

      if (privateKeyFile) formData.append('privateKeyFile', privateKeyFile);
      else if (generatedPrivateKey) formData.append('privateKey', generatedPrivateKey);
    }

    const endpoint = selectedAlgo === 'dsa'
      ? (selectedOp === 'encrypt' ? '/sign' : '/verify')
      : (selectedOp === 'encrypt' ? '/encrypt' : '/decrypt');

    const response = await fetch(API_BASE + endpoint, { method: 'POST', body: formData });

    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.message || `Error: ${response.status}`);
    }

    if (selectedAlgo === 'dsa' && selectedOp === 'decrypt') {
      const data = await response.json();
      showResult(
        data.valid ? '✅' : '❌',
        data.valid ? 'Firma válida' : 'Firma inválida',
        `Algoritmo: ${info.name}\nArchivo: ${selectedFile.name}`,
        null
      );
    } else {
      const blob = await response.blob();

      // Intentar obtener el nombre del header del servidor
      let downloadName = getFileNameFromResponse(response);

      // Si no viene del servidor, construir el nombre manualmente
      if (!downloadName) {
        if (selectedAlgo === 'dsa' && selectedOp === 'encrypt') {
          downloadName = selectedFile.name + '.sig';
        } else if (selectedOp === 'encrypt') {
          downloadName = selectedFile.name + '.enc';
        } else {
          downloadName = selectedFile.name.endsWith('.enc')
            ? selectedFile.name.slice(0, -4)
            : 'descifrado_' + selectedFile.name;
        }
      }

      resultBlob = blob;
      resultFileName = downloadName;

      showResult(
        '✅',
        selectedOp === 'encrypt' ? 'Imagen cifrada exitosamente' : 'Imagen descifrada exitosamente',
        `Algoritmo: ${info.name}\nArchivo: ${selectedFile.name}\nResultado: ${downloadName}`,
        blob
      );
    }
  } catch (err) {
    showResult('❌', 'Error: ' + err.message, '', null);
  } finally {
    btnExecute.classList.remove('loading');
    updateExecuteButton();
  }
});

function showResult(icon, message, details, blob) {
  resultIcon.textContent = icon;
  resultMessage.textContent = message;
  resultDetails.textContent = details;
  resultDetails.style.display = details ? '' : 'none';
  btnDownload.style.display = blob ? '' : 'none';
  cardResult.classList.remove('hidden');
  cardResult.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

// descargar resultado
btnDownload.addEventListener('click', () => {
  if (resultBlob) {
    forceDownload(resultBlob, resultFileName);
  }
});

// utilidades
function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

/**
 * Fuerza la descarga de un blob con un nombre específico.
 */
function forceDownload(blob, filename) {
  const forceBlob = new Blob([blob], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(forceBlob);

  const a = document.createElement('a');
  a.href = url;
  a.setAttribute('download', filename || 'archivo_descargado');

  a.style.position = 'fixed';
  a.style.left = '-9999px';
  a.style.top = '-9999px';
  document.body.appendChild(a);

  const evt = new MouseEvent('click', {
    view: window,
    bubbles: false,
    cancelable: true
  });
  a.dispatchEvent(evt);

  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 10000);
}

function downloadText(content, filename) {
  const blob = new Blob([content], { type: 'application/octet-stream' });
  forceDownload(blob, filename);
}

function getFileNameFromResponse(response) {
  const disposition = response.headers.get('Content-Disposition');
  if (!disposition) return null;

  let match = disposition.match(/filename\*=UTF-8''(.+)/i);
  if (match) return decodeURIComponent(match[1]);

  match = disposition.match(/filename="(.+?)"/i);
  if (match) return match[1];

  match = disposition.match(/filename=([^;\s]+)/i);
  if (match) return match[1];

  return null;
}
