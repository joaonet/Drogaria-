// Database simulation
const submittedReports = [
    {
        protocol: '#DM-2026-89412',
        unidade: 'Loja 1 - CANAA COM DE PROD FARM LTDA - Av. Aderup nº 595',
        categoria: 'Operação da Loja',
        status: 'Em Análise',
        date: '02/10/2026',
        feedback: 'O relato foi recebido pela Ouvidoria da Rede DrogaMárys e está sob análise do comitê de compliance.'
    },
    {
        protocol: '#DM-2026-78105',
        unidade: 'Loja 3 - AVIÃO MARYS COMERCIO DE MEDICAMENTOS LTDA - PC Santos Dumont Nº 63',
        categoria: 'Elogios e Reconhecimentos',
        status: 'Concluído',
        date: '28/09/2026',
        feedback: 'Elogio registrado na ficha do colaborador e transmitido à gerência regional.'
    }
];

let attachedFiles = [];

// Toggle Identity conditional fields
function toggleIdentityFields(show) {
    const fieldsContainer = document.getElementById('identificacaoFields');
    if (show) {
        fieldsContainer.classList.remove('hidden');
    } else {
        fieldsContainer.classList.add('hidden');
    }
}

// Auto select category from cards and smooth scroll
function selectCategoryAndScroll(categoryName) {
    const radios = document.getElementsByName('categoria');
    for (let radio of radios) {
        if (radio.value === categoryName || radio.value.includes(categoryName.split(' ')[0])) {
            radio.checked = true;
            break;
        }
    }

    document.getElementById('relato').scrollIntoView({ behavior: 'smooth' });
}

// Character Counter
function updateCharCount(textarea) {
    const counter = document.getElementById('charCounter');
    counter.innerText = `${textarea.value.length} / 2000 caracteres`;
}

// Handle File Upload Simulation
function handleFileSelect(event) {
    const files = Array.from(event.target.files);
    const previewList = document.getElementById('filePreviewList');

    files.forEach(file => {
        attachedFiles.push(file);
        const fileTag = document.createElement('div');
        fileTag.className = 'bg-slate-100 text-slate-800 text-xs font-medium px-3 py-1.5 rounded-lg border border-slate-300 flex items-center gap-2';
        fileTag.innerHTML = `
            <i class="fa-solid fa-paperclip text-brand-gold"></i>
            <span class="max-w-[150px] truncate">${file.name}</span>
            <button type="button" onclick="removeFile('${file.name}', this)" class="text-slate-400 hover:text-red-500 ml-1">
                <i class="fa-solid fa-xmark"></i>
            </button>
        `;
        previewList.appendChild(fileTag);
    });
}

function removeFile(fileName, btn) {
    attachedFiles = attachedFiles.filter(f => f.name !== fileName);
    btn.parentElement.remove();
}

// Handle Form Submit
function handleFormSubmit(event) {
    event.preventDefault();

    const unidade = document.getElementById('unidade').value;
    const categoria = document.querySelector('input[name="categoria"]:checked')?.value || 'Geral';
    const identificacaoType = document.querySelector('input[name="identificacao"]:checked').value;

    const randomNum = Math.floor(10000 + Math.random() * 90000);
    const protocolCode = `#DM-2026-${randomNum}`;

    const newReport = {
        protocol: protocolCode,
        unidade: unidade,
        categoria: categoria,
        identificacao: identificacaoType,
        status: 'Novo',
        date: new Date().toLocaleDateString('pt-BR'),
        relato: document.getElementById('relatoTexto').value.trim(),
        feedback: 'Relato recebido recentemente. Em fila de triagem pela ouvidoria.',
        ...(identificacaoType === 'identificado' ? {
            nome: document.getElementById('nomeUser').value.trim(),
            email: document.getElementById('emailUser').value.trim(),
            telefone: document.getElementById('telefoneUser').value.trim(),
            cargo: document.getElementById('cargoUser').value.trim()
        } : {})
    };
    submittedReports.unshift(newReport);
    let storedReports = [];
    try {
        const savedReports = JSON.parse(localStorage.getItem('ouvidoriaReports') || '[]');
        storedReports = Array.isArray(savedReports) ? savedReports : [];
    } catch {
        storedReports = [];
    }
    const reportsByProtocol = new Map(submittedReports.map(report => [report.protocol, report]));
    storedReports.forEach(report => reportsByProtocol.set(report.protocol, report));
    reportsByProtocol.set(newReport.protocol, newReport);
    localStorage.setItem('ouvidoriaReports', JSON.stringify([
        newReport,
        ...Array.from(reportsByProtocol.values()).filter(report => report.protocol !== newReport.protocol)
    ]));

    addReportToDashTable(newReport);

    document.getElementById('newProtocolCode').innerText = protocolCode;
    document.getElementById('successModal').classList.remove('hidden');

    document.getElementById('ouvidoriaForm').reset();
    document.getElementById('filePreviewList').innerHTML = '';
    document.getElementById('charCounter').innerText = '0 / 2000 caracteres';
    toggleIdentityFields(false);
    attachedFiles = [];
}

// Add to Dashboard
function addReportToDashTable(report) {
    const tableBody = document.getElementById('dashTableBody');
    const row = document.createElement('tr');
    row.innerHTML = `
        <td class="p-3 font-mono font-bold text-brand-yellow">${report.protocol}</td>
        <td class="p-3 text-slate-300">${report.unidade.replace(/^DrogaM[aá]rys - /, '')}</td>
        <td class="p-3 text-slate-300">${report.categoria}</td>
        <td class="p-3 text-slate-400">Recente</td>
        <td class="p-3"><span class="bg-blue-500/20 text-blue-400 border border-blue-500/30 px-2 py-0.5 rounded-full text-[10px] font-bold">Novo</span></td>
    `;
    tableBody.insertBefore(row, tableBody.firstChild);

    const totalEl = document.getElementById('dashTotalCount');
    totalEl.innerText = parseInt(totalEl.innerText) + 1;
}

// Protocol Status Check
function checkProtocolStatus() {
    const input = document.getElementById('protocolInput').value.trim().toUpperCase();
    const resultBox = document.getElementById('protocolResult');

    if (!input) {
        alert('Por favor, insira um número de protocolo válido.');
        return;
    }

    let storedReports = [];
    try {
        const savedReports = JSON.parse(localStorage.getItem('ouvidoriaReports') || '[]');
        storedReports = Array.isArray(savedReports) ? savedReports : [];
    } catch {
        storedReports = [];
    }
    const reportsByProtocol = new Map(submittedReports.map(report => [report.protocol, report]));
    storedReports.forEach(report => reportsByProtocol.set(report.protocol, report));
    const found = Array.from(reportsByProtocol.values()).find(r => r.protocol.toUpperCase() === input);

    if (found) {
        document.getElementById('resProtocolNum').innerText = found.protocol;
        document.getElementById('resStatusBadge').innerText = found.status;
        document.getElementById('resDate').innerText = found.date;
        document.getElementById('resUnidade').innerText = found.unidade;
        document.getElementById('resFeedback').innerText = found.feedback;

        resultBox.classList.remove('hidden');
    } else {
        alert('Protocolo não localizado. Verifique se digitou corretamente (Ex: #DM-2026-89412).');
        resultBox.classList.add('hidden');
    }
}

// Copy Protocol Code
function copyProtocolCode() {
    const code = document.getElementById('newProtocolCode').innerText;
    const tempInput = document.createElement('input');
    tempInput.value = code;
    document.body.appendChild(tempInput);
    tempInput.select();
    document.execCommand('copy');
    document.body.removeChild(tempInput);
    alert('Código de protocolo copiado para a área de transferência!');
}

// Modals Toggles
function closeSuccessModal() {
    document.getElementById('successModal').classList.add('hidden');
}

function toggleDashboardModal() {
    const modal = document.getElementById('dashboardModal');
    modal.classList.toggle('hidden');
}
