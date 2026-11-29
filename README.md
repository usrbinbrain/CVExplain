# CVExplain

O CVExplain consulta vulnerabilidades na NVD e gera análises defensivas em português, adaptadas ao perfil de leitura. O Ollama roda na máquina local e o SQLite guarda o histórico e as preferências.

## Iniciar com Docker

Com o Docker Desktop e o Ollama em execução, obtenha o repositorio, confira se o modelo está disponível e suba a aplicação.

```powershell
git clone https://github.com/usrbinbrain/CVExplain.git
ollama list
docker compose up -d --build --remove-orphans
```

O modelo padrão é definido em `OLLAMA_MODEL`, com `gemma4:e4b` como valor inicial. Caso use esse modelo e ele ainda não apareça na lista, execute `ollama pull gemma4:e4b`.

Abra [CVExplain](http://127.0.0.1:8000), clique em **Criar conta** e consulte uma CVE, como `CVE-2024-45230`. Na página de detalhes, selecione um perfil e clique em **Gerar análise**. **Histórico** reúne consultas e análises da sua conta.

O Compose usa `cvexplain-web` como nome da imagem e do contêiner e `cvexplain_default` como nome da rede. As migrações rodam na inicialização. O banco e a chave de assinatura do Django ficam no volume `vulnvoice-data`. Use `docker compose down` para parar o app preservando os dados. Use `docker compose logs -f web` para ver os logs.

## Consulta e análise

- A consulta individual exibe descrição oficial, gravidade e vetor CVSS, CWEs, critérios CPE, datas, referências e presença no CISA KEV conforme a resposta da NVD. O explorador inclui filtros por tecnologia, gravidade CVSS v3.x ou v4.0 e CISA KEV. [API NVD 2.0](https://nvd.nist.gov/developers/vulnerabilities)
- As análises são geradas em português brasileiro com saída JSON validada e salvas por conta, CVE e perfil. A aplicação exibe os dados oficiais em um painel próprio. Os seis perfis são executivo, CISO, SOC, pentester, desenvolvedor e iniciante. [Saídas estruturadas do Ollama](https://docs.ollama.com/capabilities/structured-outputs)

O serviço web é publicado em `127.0.0.1`. Dentro do contêiner, o Django acessa o Ollama no host via `host.docker.internal:11434`. A consulta e os filtros da NVD precisam de internet. Se necessário, copie `.env.example` para `.env` e ajuste `VULNVOICE_PORT`, o modelo padrão, os tempos limite ou a chave da NVD. [Rede do Docker Desktop](https://docs.docker.com/desktop/features/networking/networking-how-tos/)

## Preferências

Cada cartão de **Preferências** permite ajustar uma opção da sua conta.

- **Perfil de leitura** define o perfil selecionado ao abrir uma CVE.
- **Tema** permite alternar entre a aparência clara e escura.
- **Modelo do Ollama** define o modelo usado nas próximas análises. A lista mostra os modelos instalados no Ollama em execução. A opção padrão do servidor segue `OLLAMA_MODEL`.
- **Segurança** abre o formulário de troca de senha. Informe a senha atual e confirme a nova senha para concluir.

Use **Salvar preferências** para gravar o perfil, o tema e o modelo. A troca de senha é salva no próprio formulário.

## Endpoints HTTP

As rotas da área de trabalho usam a sessão do Django. A tabela lista os métodos usados pela interface. Os formulários `POST` exigem um token CSRF.

| Rota | Método | Sessão exigida | Uso |
| --- | --- | --- | --- |
| `/` | GET | Sim | Painel com consultas recentes e indicadores. |
| `/entrar/` | GET, POST | Não | Exibe o formulário e autentica. Aceita `next` para retorno a uma página do app. |
| `/sair/` | POST | Não | Encerra a sessão e redireciona para a tela de entrada. |
| `/cadastro/` | GET, POST | Não | Exibe o formulário e cria uma conta. |
| `/consultar/` | GET | Sim | Recebe `cve_id` e redireciona para o detalhe da CVE. |
| `/explorar/` | GET | Sim | Pesquisa a NVD com `keyword`, `severity`, `cvss_version`, `kev_only`, `page` e `page_size`. |
| `/cve/{cve_id}/` | GET | Sim | Exibe o registro da NVD e a análise salva. `perfil` seleciona a análise exibida. |
| `/cve/{cve_id}/analisar/` | POST | Sim | Gera e salva uma análise para o campo de formulário `profile`. |
| `/historico/` | GET | Sim | Lista consultas e análises. `consultas` e `analises` controlam a paginação de cada lista. |
| `/preferencias/` | GET, POST | Sim | Exibe e salva `profile`, `dark_mode` e `model_name` para a conta. |
| `/preferencias/senha/` | GET, POST | Sim | Recebe `old_password`, `new_password1` e `new_password2`. Retorna às preferências após a troca. |
| `/healthz/` | GET | Não | Verifica o acesso ao SQLite e responde com `ok`. |

Em `/explorar/`, `cvss_version` aceita `3` ou `4` e `page_size` aceita `10`, `20` ou `50`. Para `perfil` e `profile`, use `executive`, `ciso`, `soc`, `pentester`, `developer` ou `beginner`.

## Testes

```powershell
docker compose exec web python manage.py check
docker compose exec web python manage.py makemigrations --check --dry-run
docker compose exec web python manage.py test
```
