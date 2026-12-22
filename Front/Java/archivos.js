// configuración de la API
const API_BASE = 'http://localhost:5299/api/crypto';

// información del algoritmo
const ALGO_INFO = {
  rijndael: {
    name: 'Rijndael (AES)',
    tipo: 'simetrico',
    desc: 'Rijndael (AES) — cifrado simétrico de bloque. Usa la misma clave para encriptar y desencriptar. Ideal para archivos de cualquier tamaño.',
    keyHint: 'AES requiere clave de 16, 24 o 32 caracteres'
  },
  tripledes: {
    name: 'Triple DES',
    tipo: 'simetrico',
    desc: 'Triple DES — aplica el cifrado DES tres veces. Clave de 24 caracteres. Robusto para datos legados.',
    keyHint: '3DES requiere clave de exactamente 24 caracteres'
  },
  rc2: {
    name: 'RC2',
    tipo: 'simetrico',
    desc: 'RC2 — cifrado de bloque con clave variable (8 a 16 caracteres). Rápido y ligero.',
    keyHint: 'RC2 requiere clave de 8 a 16 caracteres'
  },
  rsa: {
    name: 'RSA',
    tipo: 'asimetrico',
    desc: 'RSA — cifrado asimétrico con par de llaves (pública/privada). La llave pública encripta, la privada desencripta.',
    keyHint: ''
  },
  dsa: {
    name: 'DSA',
    tipo: 'asimetrico',
    desc: 'DSA — Algoritmo de Firma Digital. Firma archivos con llave privada y verifica con la pública. No encripta, solo firma.',
    keyHint: ''
  },
  ecdh: {
    name: 'ECDH',
    tipo: 'asimetrico',
    desc: 'ECDH — Intercambio de claves con Curvas Elípticas. Dos partes generan un secreto compartido que se usa para cifrar con AES.',
    keyHint: ''
  }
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

// elementos del DOM
const dropZone = document.getElementById('drop-zone');
const dropPrompt = document.getElementById('drop-prompt');
const filePreview = document.getElementById('file-preview');
const fileInput = document.getElementById('file-input');
const fileName = document.getElementById('file-name');
const fileSize = document.getElementById('file-size');
const btnRemove = document.getElementById('btn-remove');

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

// inicialización
(function init() {
  // Leer algoritmo de URL si viene del menú (ej: ?algo=rsa)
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

// drag y drop + click para seleccionar archivo
dropZone.addEventListener('click', () => {
  if (!selectedFile) fileInput.click();
});

fileInput.addEventListener('change', (e) => {
  if (e.target.files.length > 0) {
    handleFile(e.target.files[0]);
  }
});

dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropZone.classList.add('drag-over');
});

dropZone.addEventListener('dragleave', () => {
  dropZone.classList.remove('drag-over');
});

dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  if (e.dataTransfer.files.length > 0) {
    handleFile(e.dataTransfer.files[0]);
  }
});

function handleFile(file) {
  selectedFile = file;
  fileName.textContent = file.name;
  fileSize.textContent = formatBytes(file.size);
  dropPrompt.style.display = 'none';
  filePreview.style.display = 'flex';
  updateExecuteButton();
}

btnRemove.addEventListener('click', (e) => {
  e.stopPropagation();
  selectedFile = null;
  fileInput.value = '';
  dropPrompt.style.display = '';
  filePreview.style.display = 'none';
  updateExecuteButton();
});

// tabs de selección de tipo de algoritmo
tabSimetrico.addEventListener('click', () => {
  tabSimetrico.classList.add('active');
  tabAsimetrico.classList.remove('active');
  gridSimetrico.classList.remove('hidden');
  gridAsimetrico.classList.add('hidden');

  // Seleccionar primer simétrico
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

  // Seleccionar primer asimétrico
  selectedAlgo = 'rsa';
  document.querySelectorAll('.algo-card').forEach(c => c.classList.remove('selected'));
  document.getElementById('algo-rsa').classList.add('selected');
  updateAlgoInfo();
  updateKeySection();
  updateExecuteButton();
});

// seleccion de algoritmos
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
  keyHint.textContent = info.keyHint;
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

  // Actualizar texto del botón de operación para DSA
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
    namePrivate.textContent = '✅ ' + privateKeyFile.name;
    zonePrivateKey.classList.add('has-file');
    updateExecuteButton();
  }
});

// generar llaves 
btnGenerateKeys.addEventListener('click', async () => {
  btnGenerateKeys.textContent = ' Generando...';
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

    // Marcar como que ya tiene llaves
    promptPublic.classList.add('hidden');
    namePublic.classList.remove('hidden');
    namePublic.textContent = 'Llave pública generada';
    zonePublicKey.classList.add('has-file');

    promptPrivate.classList.add('hidden');
    namePrivate.classList.remove('hidden');
    namePrivate.textContent = 'Llave privada generada';
    zonePrivateKey.classList.add('has-file');

    updateExecuteButton();
  } catch (err) {
    alert('Error generando llaves: ' + err.message);
  } finally {
    btnGenerateKeys.textContent = ' Generar nuevas llaves XML';
    btnGenerateKeys.disabled = false;
  }
});

// Descargar llaves generadas
btnDownloadPublic.addEventListener('click', () => {
  if (generatedPublicKey) {
    downloadText(generatedPublicKey, `${selectedAlgo}_llave_publica.xml`);
  }
});

btnDownloadPrivate.addEventListener('click', () => {
  if (generatedPrivateKey) {
    downloadText(generatedPrivateKey, `${selectedAlgo}_llave_privada.xml`);
  }
});

// actializar botón de ejecutar
function updateExecuteButton() {
  const info = ALGO_INFO[selectedAlgo];
  let canExecute = !!selectedFile;

  if (info.tipo === 'simetrico') {
    // No validamos la key aquí, la validará el backend
    // pero necesitamos que haya archivo
  } else {
    // Necesitamos llaves para asimétricos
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
    btnExecuteText.textContent = selectedOp === 'encrypt' ? 'Firmar archivo' : 'Verificar firma';
  } else {
    btnExecuteText.textContent = selectedOp === 'encrypt' ? 'Encriptar archivo' : 'Desencriptar archivo';
  }
}

// Escuchar cambios en input de clave para actualizar
inputKey.addEventListener('input', updateExecuteButton);

// ejecuta el algoritmo 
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
      // Enviar llaves XML
      if (publicKeyFile) {
        formData.append('publicKeyFile', publicKeyFile);
      } else if (generatedPublicKey) {
        formData.append('publicKey', generatedPublicKey);
      }

      if (privateKeyFile) {
        formData.append('privateKeyFile', privateKeyFile);
      } else if (generatedPrivateKey) {
        formData.append('privateKey', generatedPrivateKey);
      }
    }

    const endpoint = selectedAlgo === 'dsa'
      ? (selectedOp === 'encrypt' ? '/sign' : '/verify')
      : (selectedOp === 'encrypt' ? '/encrypt' : '/decrypt');

    const response = await fetch(API_BASE + endpoint, {
      method: 'POST',
      body: formData
    });

    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.message || `Error del servidor: ${response.status}`);
    }

    // Si es verificación DSA, el resultado es JSON
    if (selectedAlgo === 'dsa' && selectedOp === 'decrypt') {
      const data = await response.json();
      showResult(
        data.valid ? '✅' : '❌',
        data.valid ? 'Firma válida — el archivo es auténtico' : 'Firma inválida — el archivo fue modificado',
        `Algoritmo: ${info.name}\nOperación: Verificar firma\nArchivo: ${selectedFile.name}`,
        null
      );
    } else {
      // Resultado es un archivo para descargar
      const blob = await response.blob();

      // Intentar obtener el nombre del archivo desde el header del servidor
      let downloadName = getFileNameFromResponse(response);

      // Si no viene del servidor, construir el nombre manualmente
      if (!downloadName) {
        if (selectedAlgo === 'dsa' && selectedOp === 'encrypt') {
          downloadName = selectedFile.name + '.sig';
        } else if (selectedOp === 'encrypt') {
          downloadName = selectedFile.name + '.enc';
        } else {
          // Al desencriptar, quitar la extensión .enc
          downloadName = selectedFile.name.endsWith('.enc')
            ? selectedFile.name.slice(0, -4)
            : 'descifrado_' + selectedFile.name;
        }
      }

      resultBlob = blob;
      resultFileName = downloadName;

      showResult(
        '✅',
        selectedAlgo === 'dsa'
          ? 'Archivo firmado exitosamente'
          : (selectedOp === 'encrypt' ? 'Archivo cifrado exitosamente' : 'Archivo descifrado exitosamente'),
        `Algoritmo: ${info.name}\nOperación: ${selectedOp === 'encrypt' ? (selectedAlgo === 'dsa' ? 'Firmar' : 'Encriptar') : (selectedAlgo === 'dsa' ? 'Verificar' : 'Desencriptar')}\nArchivo original: ${selectedFile.name}\nArchivo resultado: ${downloadName}`,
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

  // Scroll al resultado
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
 * Re-crea el blob como application/octet-stream para que el navegador
 * NO intente abrirlo y respete el atributo download.
 */
function forceDownload(blob, filename) {
  // Re-crear el blob como octet-stream para forzar descarga
  const forceBlob = new Blob([blob], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(forceBlob);

  const a = document.createElement('a');
  a.href = url;
  a.setAttribute('download', filename || 'archivo_descargado');

  // Agregar al DOM, hacer visible brevemente (algunos navegadores lo requieren)
  a.style.position = 'fixed';
  a.style.left = '-9999px';
  a.style.top = '-9999px';
  document.body.appendChild(a);

  // Usar MouseEvent en vez de .click() para mejor compatibilidad
  const evt = new MouseEvent('click', {
    view: window,
    bubbles: false,
    cancelable: true
  });
  a.dispatchEvent(evt);

  // Esperar 10 segundos antes de limpiar para archivos grandes
  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 10000);
}

/**
 * Descarga contenido de texto (llaves XML) como archivo.
 */
function downloadText(content, filename) {
  const blob = new Blob([content], { type: 'application/octet-stream' });
  forceDownload(blob, filename);
}

/**
 * Extrae el nombre del archivo del header Content-Disposition de la respuesta.
 */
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
