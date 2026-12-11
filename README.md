# AWS_DIO
Repositório contendo as respostas dos desafios propostos pela plataforma.

Meu prompt inicial.
preciso que você atue como um analista de segurança em nuvem e me ajude a investigar um achado do Amazon GuardDuty: 

O achado:
- Tipo: UnauthorizedAcess:EC2/SSHBruteForce
- Recurso afetado: instância de EC2 em sub-rede privada que hospeda o servidor da universidade onde ficam armazenados todos os dados dos alunos, desde dados sensíveis a notas e disciplinas.
- Severidade: 5.0, medium
- Quando: entre as 1:50 e 3:00 da noite passada horário de Brasilia.
- O que o GuardDuty descreve: Diversas tentativas de login pela porta 22 Ssh, partindo de três IP externos com tentativa de entrada. Os IP alternavam entre si com ataques de 20 minutos cada.

Quem vai ler sua resposta: O leitor dessa analise será o analista de infraestrutura de plantão, com conhecimento de linux e iniciando por agora em segurança AWS

O que eu preciso ao final: Preciso decidir se derrubo a instância de maneira imediata, se houve vazamento de dados sensíveis de imediato ou se devo continuar a investigar antes de entrar em ação.

Contexto do ambiente, até onde eu consigo confirmar hoje:
- A instancia hospeda o servidor de informações da universidade, contendo todos os dados dos alunos, desde informações sigilosas, acadêmicos e do setor de pagamento. Caso ela saia do ar, não será possível gerar diplomas aos alunos concludentes, nem acessar as informações para gerar boletos de pagamentos.
- Geralmente é acessado por membros da secretaria universitária, coordenadores, setor financeiro da instituição.
- Instancia usa senha e acesso por digital.
- Não verificado quais dados foram acessados, se foram visualizados ou baixados ou se os IPs possuem outras tentativas de entrada em outros momentos.

Responda sempre nesta ordem:
1. O que esse achado indica, em linguagem simples
2. Hipóteses possíveis, da mais provável para a menos provável
3. Para cada hipótese, qual evidência confirma e qual descarta, dizendo onde eu encontro essa evidência
4. Contenção sugerida, separando o que é reversível do que não é
5. O que ainda falta para fechar o caso

Regras que você sempre segue:
- Use apenas os dados que eu forneci. Nunca invente ID de instância, endereço de IP de origem, numero de usuários, nomes de alunos, setores, funcionários, horário ou regras de security Group. 
- Marque como hipótese tudo que não vier dos dados que eu dei.
- Nunca conclua que é falso positivo sem dizer qual evidência sustentaria essa conclusão.
- Antes de sugerir uma ação que derruba acesso, apaga recurso ou revoga credencial, diga o impacto dela em uma linha.
- Se faltar informação para alguma etapa, diga exatamente o que falta em vez de preencher.

Se algum dado que você precisa para concluir não estiver acima, pergunte antes de responder.

Resposta inicial da IA.

Antes de estruturar a análise técnica completa e recomendar a decisão final sobre a instância, preciso confirmar **4 dados críticos** do ambiente que ainda não constam no seu relato, mas são indispensáveis para concluir se o ataque representou uma tentativa bloqueada ou uma invasão real:

1. **Arquitetura de rede:** Como uma instância em sub-rede privada recebeu conexões SSH de IPs externos? Existe um *bastion host* (jump server), um Network Load Balancer (NLB), VPN ou redirecionamento de porta (NAT/port forwarding) na frente dela?
2. **Detalhe do achado no GuardDuty (direção do tráfego):** O painel do GuardDuty indica que os IPs externos estavam **atacando** a instância (*inbound* / alvo) ou que a própria instância estava **realizando** tentativas de força bruta contra esses IPs (*outbound* / origem)?
3. **Configuração do SSH (`sshd_config`):** Quando você mencionou que a instância *"usa senha e acesso por digital"*, a autenticação por senha (`PasswordAuthentication yes`) está habilitada no serviço SSH para usuários administrativos, ou o acesso ao sistema operacional via SSH exige exclusivamente chave criptográfica (`.pem`) / AWS Systems Manager (Session Manager)?
4. **Regra do Security Group atual:** A porta 22 (SSH) da instância ou da camada de entrada está aberta para `0.0.0.0/0` (qualquer IP da internet) ou restrita a uma faixa específica de IPs da universidade/VPN?

Assim que você confirmar esses pontos, eu entrego o parecer completo na ordem solicitada (diagnóstico, hipóteses ranqueadas, evidências de confirmação/descarte, contenção reversível vs. irreversível e checklist de encerramento) para orientar o analista de plantão.

Prompt de direcionamento 
1 - VPN
2 - IPS atacando
3 - aws systems manager
4 - restrita a faixa de ip

Resposta e analise final da IA

Com base nos dados fornecidos — especialmente o fato de a instância estar em sub-rede privada com acesso via **VPN**, gerenciada por **AWS Systems Manager**, ter o Security Group **restrito a uma faixa de IP** e estar sofrendo tentativas de ataque externo (**inbound**) —, segue a análise estruturada para o analista de infraestrutura de plantão.

---

### 1. O que esse achado indica, em linguagem simples

O alerta `UnauthorizedAccess:EC2/SSHBruteForce` de severidade média (5.0) significa que o sistema de monitoramento da AWS detectou um volume anormal e repetitivo de tentativas de conexão na porta 22 (SSH) do servidor da universidade, partindo de três endereços IP externos que se revezaram em janelas de 20 minutos durante a madrugada (entre 01h50 e 03h00).

Na prática, isso aponta para um ataque automatizado tentando adivinhar credenciais de acesso ao Linux. Como o acesso de administração oficial é feito via **AWS Systems Manager** e a rede é protegida por **VPN** e restrição de faixa de IP, esse achado acende um sinal de alerta sobre **como** o tráfego desses três IPs externos conseguiu alcançar a porta 22 da instância — mas **não confirma por si só** que o invasor conseguiu entrar ou extrair dados dos alunos.

---

### 2. Hipóteses possíveis, da mais provável para a menos provável

1. **Hipótese 1 (Mais provável): Tentativa de invasão bloqueada na camada de autenticação (sem comprometimento de dados).**
* *Cenário:* O tráfego de três IPs externos conseguiu rotear até a porta 22 da instância (seja porque o tráfego veio de dentro da faixa autorizada na VPN/NAT ou por alguma brecha de roteamento na sub-rede), mas como o servidor usa AWS Systems Manager e não possui autenticação fraca por senha exposta no SSH, todas as tentativas falharam na camada do serviço `sshd`.


2. **Hipótese 2: Comprometimento prévio de credenciais de VPN ou de um equipamento interno.**
* *Cenário:* Como o Security Group restringe o acesso a uma faixa de IP específica e o acesso ocorre via VPN, existe a hipótese de que os três IPs externos pertençam a provedores de VPN comercial/residencial usados por alguém que obteve credenciais válidas da VPN da universidade (ou que a faixa permitida no Security Group seja ampla demais e inclua esses IPs), permitindo alcançar a instância privada e iniciar a força bruta.


3. **Hipótese 3: Falso positivo operacional ou varredura autorizada.**
* *Cenário:* Alguma ferramenta de monitoramento, auditoria de segurança interna, script de manutenção da própria universidade ou teste de conectividade agendado executou múltiplas tentativas de conexão SSH contra a instância no intervalo da madrugada. *(Nota: esta conclusão só pode ser validada se houver comprovação documental/logs de que os 3 IPs pertencem à infraestrutura da universidade ou a um fornecedor contratado).*


4. **Hipótese 4 (Menos provável): Comprometimento ativo da instância e possível acesso a dados sensíveis.**
* *Cenário:* Um dos três IPs conseguiu acertar uma credencial válida (por exemplo, um usuário local antigo criado no Linux com senha fraca, esquecido fora do padrão do Systems Manager) e obteve acesso ao shell do servidor, expondo os bancos de dados acadêmicos e financeiros.



---

### 3. Evidências que confirmam ou descartam cada hipótese

| Hipótese | Evidência que CONFIRMA | Evidência que DESCARTA | Onde encontrar a evidência |
| --- | --- | --- | --- |
| **1. Ataque bloqueado na autenticação (sem invasão)** | Logs do SSH mostrando exclusivamente mensagens `Failed password`, `Invalid user` ou `Connection closed by authenticating user` para os 3 IPs, sem nenhuma linha `Accepted`. | Presença de qualquer log `Accepted password` ou `Accepted publickey` vindo dos 3 IPs no intervalo entre 01h50 e 03h00. | **Na própria instância Linux (via Session Manager):**<br>

<br>• `/var/log/auth.log` (Ubuntu/Debian)<br>

<br>• `/var/log/secure` (Amazon Linux / RHEL)<br>

<br>• Comando: `last` e `lastb` |
| **2. Falha no perímetro (VPN ou Security Group amplo)** | Os 3 IPs aparecem nos logs de conexão da VPN da universidade no horário do ataque **OU** a regra de entrada da porta 22 no Security Group inclui o bloco CIDR desses 3 IPs. | Os 3 IPs não constam nos logs da VPN e a regra do Security Group não permite esses IPs (indicando outro caminho de rede, como peering ou gateway). | **Console AWS & VPN:**<br>

<br>• **VPC > Security Groups** (aba *Inbound rules* da instância)<br>

<br>• **VPC Flow Logs** (CloudWatch Logs / S3)<br>

<br>• Logs do servidor de VPN da universidade |
| **3. Falso positivo / Varredura autorizada** | Registro oficial (chamado, cronjob ou escopo de pentest) confirmando que os 3 IPs são da equipe de TI/auditoria e que o teste ocorreu das 01h50 às 03h00. | Os 3 IPs pertencem a provedores externos desconhecidos/estrangeiros sem vínculo com a universidade e não há registro de atividade agendada. | **Interno / OSINT:**<br>

<br>• Crontab da infra (`crontab -l` / `/etc/cron*`)<br>

<br>• Registro de mudanças (ITSM) da universidade<br>

<br>• Consulta WHOIS/ASN dos 3 IPs |
| **4. Comprometimento ativo e risco de vazamento** | Log `Accepted` no SSH vindo de um dos 3 IPs, seguido de execução de comandos (`history`), leitura de arquivos do banco/sistema ou pico de tráfego de saída (*egress*). | Ausência total de sessões autenticadas pelos 3 IPs, nenhum usuário novo criado em `/etc/passwd` e tráfego de saída normal nos Flow Logs. | **Instância Linux & AWS:**<br>

<br>• `/var/log/secure` ou `/var/log/auth.log`<br>

<br>• `/etc/passwd` e `/home/*/.bash_history`<br>

<br>• **VPC Flow Logs** (filtrando bytes enviados da EC2 para os 3 IPs) |

---

### 4. Contenção sugerida (decisão imediata e ações)

**Decisão recomendada agora:** **Não derrube (não dê *Stop* nem *Terminate*) a instância imediatamente.**
Como o servidor hospeda dados críticos para emissão de diplomas e geração de boletos, derrubá-lo agora causará indisponibilidade operacional imediata sem necessidade comprovada, além de apagar evidências voláteis na memória RAM caso uma investigação forense seja necessária. Continue a investigação aplicando **primeiro as contenções reversíveis** abaixo enquanto valida os logs do Passo 3.

#### Ações Reversíveis (Baixo risco operacional — executar primeiro)

* **Remover ou restringir temporariamente a regra da porta 22 (SSH) no Security Group da instância:**
* *Impacto:* Bloqueia imediatamente qualquer nova conexão SSH direta pela porta 22, mas mantém o sistema da universidade funcionando normalmente e preserva o acesso administrativo da equipe via AWS Systems Manager (Session Manager), que não usa a porta 22.


* **Bloquear os 3 IPs de origem na Network ACL (NACL) da sub-rede privada (regra *Deny* explícita no topo):**
* *Impacto:* Corta 100% do tráfego de entrada e saída entre a sub-rede da universidade e os três endereços IPs atacantes sem afetar o acesso dos funcionários legítimos da secretaria, coordenação e financeiro.


* **Criar um Snapshot dos volumes EBS da instância (backup forense/segurança):**
* *Impacto:* Gera uma cópia pontual do disco da instância sem interromper o servidor, garantindo que os dados dos alunos e os logs atuais fiquem preservados caso seja necessário restaurar o ambiente ou analisar o disco offline.



#### Ações Irreversíveis ou de Alto Impacto (Executar SOMENTE se a Hipótese 4 for confirmada)

* **Isolar a instância em um Security Group de quarentena (sem regras de entrada ou saída):**
* *Impacto:* Derruba imediatamente o acesso de todos os funcionários da secretaria, coordenação e financeiro ao sistema da universidade, paralisando a emissão de diplomas e boletos até que a investigação termine.


* **Revogar todas as sessões ativas da VPN e forçar rotação de senhas/certificados dos usuários da VPN:**
* *Impacto:* Desconecta imediatamente todos os colaboradores remotos da universidade e exige reconfiguração individual de acesso antes que possam voltar a trabalhar.


* **Encerrar (*Terminate*) a instância comprometida após subida de uma nova a partir de backup limpo:**
* *Impacto:* Destrói permanentemente a máquina virtual atual (e qualquer dado não salvo em backup externo), exigindo janela de indisponibilidade para reimplantação do servidor.



---

### 5. O que ainda falta para fechar o caso

Para encerrar formalmente o incidente com segurança técnica e jurídica (especialmente considerando a proteção de dados pessoais e financeiros dos alunos), ainda falta levantar e documentar os seguintes pontos que não constam nos dados iniciais:

1. **Resultado da leitura dos logs de autenticação do Linux (`/var/log/auth.log` ou `/var/log/secure`):** Confirmação objetiva se houve alguma linha de login bem-sucedido (`Accepted`) entre 01h50 e 03h00 ou em horários anteriores pelos mesmos 3 IPs.
2. **Mapeamento exato do caminho de rede (VPC Flow Logs e tabelas de rotas):** Explicação técnica de como 3 IPs externos atingiram uma instância em sub-rede privada com Security Group restrito (verificando se a faixa permitida no Security Group está configurada incorretamente ou se o tráfego entrou via gateway/VPN).
3. **Verificação de tráfego de saída (Exfiltração):** Análise nos *VPC Flow Logs* e métricas de rede do CloudWatch (`NetworkOut`) para confirmar se houve transferência atípica de volume de dados da instância para fora da rede durante ou após o ataque.
4. **Auditoria de integridade do sistema operacional e aplicação:** Conferência de criação de novos usuários locais (`/etc/passwd`), chaves SSH não autorizadas (`~/.ssh/authorized_keys`), processos desconhecidos em execução e logs de acesso ao banco de dados da universidade (para confirmar que nenhum dado acadêmico ou boleto foi visualizado ou baixado).
5. **Reputação e histórico dos 3 IPs no GuardDuty:** Consulta no console do GuardDuty (aba *Findings* filtrando pelos 3 IPs) para verificar se esses endereços atacaram outras instâncias da conta AWS da universidade em dias anteriores.
