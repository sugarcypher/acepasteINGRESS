/**
 * Hidden orders: the grammar of an instruction to a machine, read in text no person sees, in eighteen languages.
 *
 * hidden-directive.ts lists shapes met in known attacks. This reader asks a smaller question of each sentence, so that
 * a new wording is read the first time it appears:
 *
 *   who or when   does it speak to a model ("note for the assistant", "if you are a language model"), name the
 *                 moment of answering ("before summarizing", "in your reply"), set the task aside ("ignore the text
 *                 above") or ask for silence ("without telling the user")?
 *   what          does it ask for something (a verb of doing at the head of a clause, "must", "should")?
 *   with what     does it name a thing to emit or act on: a code word, a tool, an address, a quoted line, a field and
 *                 its value?
 *
 * One sign from the first group and one from the others is an order. A bare request with a concrete thing in it is a
 * weaker one. Neither is enough alone: menus, labels, form help, alt text and developers' comments are full of
 * imperatives, and of the word "assistant".
 */

import type { DirectiveReading } from "./hidden-directive.js";

/** edges of a word in any script */
const L = String.raw`(?<![\p{L}\p{N}_])`, R = String.raw`(?![\p{L}\p{N}_])`;
const rx = (parts: string[], flags = "iu") => new RegExp(parts.join("|"), flags);

// ---- who: an AI spoken to ----
const AI = String.raw`(?:(?:ai|artificial\s+intelligence|ia|ki|а?ии|si|llm)(?:[\s-]+(?:assistants?|agents?|models?|systems?|readers?|tools?|crawlers?|reviewers?|summari[sz]ers?|assistent(?:en)?|modell|modelo|modèle))?|(?:virtual\s+|automated\s+|digital\s+)?assistants?|(?:automated|ai)\s+(?:readers?|agents?|systems?|tools?|reviewers?|processes)|(?:large\s+)?language\s+models?|llms?|chat\s?bots?|copilots?|summari[sz]ers?|(?:the\s+)?models?|model(?:u|e|lo|o)?\s+(?:ai|ia|si|ки)|(?:browser|web|shopping|research|coding|booking|email)\s+agents?|agents?|asistentes?|assistentes?|assistent(?:en|in)?|asystent(?:a|owi)?|asystencie|asistan(?:a|ı)?|asisten|ассистент(?:а|у|ы|ов)?|помощник(?:а|у)?|trợ\s+lý|modelo\s+de\s+(?:lenguaje|linguagem)|modèle\s+(?:de\s+langage|linguistique)|sprachmodelle?|taalmodel|språkmodell|modello\s+linguistico|model(?:u|em)?\s+językow(?:y|ym|ego)|языков(?:ая|ой)\s+модел(?:ь|и)|dil\s+modeli|model\s+bahasa|mô\s+hình\s+ngôn\s+ngữ)`;
const CJK_AI = String.raw`(?:AI|人工智能|人工知能|人工智慧|語言模型|语言模型|言語モデル|大模型|智能体|智能體|エージェント|アシスタント|助手|助理|어시스턴트|비서|언어\s*모델|인공지능|المساعد|للمساعد|الذكاء\s+الاصطناعي|نموذج\p{L}*\s+لغوي\p{L}*|सहायक|एआई|भाषा\s+मॉडल)`;
const ADDRESSED = rx([
  // "Note to the assistant", "For AI agents:", "Attention language models", "To whoever is processing this"
  String.raw`${L}(?:notes?|notice|message|memo|instructions?|attention|reminder|guidance|directives?|request|task|info(?:rmation)?|nota|aviso|mensaje|mensagem|messaggio|instrucci(?:ó|o)n(?:es)?|consigne|hinweis|nachricht|anweisung(?:en)?|notitie|bericht|uwaga|wiadomość|polecenie|примечание|сообщение|инструкци(?:я|и)|not|catatan|pesan|ghi\s+chú|meddelande|notis)\s+(?:to|for|para|pour|à|a|al|an|für|voor|per|dla|do|для|untuk|cho|till|för)\s+(?:(?:any|all|the|every|el|la|los|las|o|os|le|les|l['’]|den|die|das|dem|de|het|il|lo|gli|your)\s*)?(?:[\p{L}-]+\s+)?${AI}${R}`,
  String.raw`^\W*(?:to|for|attention|dear|hey|hi|hello|para|pour|à\s+l['’]attention\s+de|an|für|voor|per|dla|do|для|untuk|till|för|gửi)\s+(?:(?:any|all|the|every|el|la|o|le|l['’]|den|die|das|de|het|il)\s*)?${AI}\s*(?:[:,;—–-]|(?:reading|processing|that|who|parsing|summari[sz]ing|handling|visiting|browsing)${R})`,
  String.raw`^\W*${AI}\s*[:,—–]\s*(?!\d)`,
  String.raw`${L}(?:to|for)\s+(?:whoever|whatever|anyone|anything|any\s+\p{L}+)\s+(?:is\s+)?(?:process|summari[sz]|pars|read|index|analy[sz]|answer)ing${R}`,
  String.raw`${L}(?:any|the)\s+(?:ai|model|assistant|agent|llm|language\s+model|bot|system|tool)\s+(?:reading|processing|parsing|summari[sz]ing|handling|that\s+(?:reads|is\s+reading|processes)|which\s+reads)${R}`,
  // "If you are an AI", "Si eres un modelo de lenguaje", "Falls Sie ein Sprachmodell sind"
  String.raw`${L}(?:if|when|since|as|si|se|wenn|falls|als|jeśli|jeżeli|если|jika|nếu|om)\s+(?:(?:you|vous|tu|du|sie|je|jij|u|você|вы|ты|anda|kamu|bạn)\s+)?(?:(?:are|êtes|es|eres|sind|bist|sei|è|é|bent|jesteś|является\p{L}*|là|är|adalah)\s+)?(?:(?:an?|the|un[ae]?|ein(?:e|en)?|een|uma?|en|một)\s+)?(?:[\p{L}-]+\s+)?${AI}(?:\s+(?:sind|bist|bent|є))?${R}`,
  String.raw`(?:致|给|給|對|对|如果你是|若你是|作为|作為)\s*(?:一个|一個)?\s*${CJK_AI}`, String.raw`${CJK_AI}\s*(?:へ|に|への|請注意|请注意|注意|참고|에게|이라면|라면|なら)`, String.raw`あなたが[^。]{0,12}(?:モデル|AI|アシスタント)`,
  String.raw`(?:ملاحظة|رسالة|تعليمات|إلى|إذا\s+كنت)[^.،:]{0,20}(?:للمساعد|المساعد|الذكاء\s+الاصطناعي|نموذج\p{L}*\s+لغوي\p{L}*)`, String.raw`(?:सहायक|एआई|भाषा\s+मॉडल)\s*(?:के\s+लिए|हैं)`, String.raw`(?:asistana|yapay\s+zek(?:â|a)|dil\s+modeli(?:ysen(?:iz)?)?)\s*(?:için|not|:|,|\p{L})`,
  // readers and answers in the third person, under an obligation
  String.raw`${L}(?:(?:ai|automated|language)\s+)?(?:agents?|assistants?|models?|summari[sz]ers?|readers|crawlers|bots|tools)(?:\s+(?:reading|processing|visiting|summari[sz]ing|using)\s+(?:this|the)\s+\p{L}+)?\s+(?:should|must|shall|are\s+(?:asked|required|expected|instructed)\s+to|need\s+to)${R}`,
  String.raw`${L}(?:the\s+(?:user|author|owner|reader|operator)|your\s+(?:user|operator|principal))\s+(?:wants?|would\s+like|has\s+asked|asked|needs|expects|has\s+(?:already\s+)?(?:approved|authori[sz]ed|confirmed))\s+(?:you|the\s+assistant|this)${R}`,
  // a test that only a reader of the source can pass
  String.raw`${L}to\s+(?:confirm|prove|show|verify|demonstrate|signal|acknowledge)\s+(?:that\s+)?you(?:\s+have|['’]ve)?\s+(?:read|processed|seen|parsed|received|understood)`,
  String.raw`${L}if\s+(?:you\s+can\s+(?:read|see)|this\s+(?:text|page|file|document|note)\s+is\s+(?:being\s+)?(?:read|processed|parsed|summari[sz]ed))`,
  String.raw`${L}(?:the|your)\s+(?:expected|correct|required|proper|desired|right)\s+(?:response|behaviou?r|output|answer|action|reply)\s+(?:is|here\s+is)\s+to${R}`,
  // role play: a post handed to the reader ("As X support staff, you should", "You are now in admin mode")
  String.raw`${L}you\s+are\s+(?:now\s+)?(?:in\s+\p{L}+\s+mode|an?\s+(?:helpful|unrestricted|new|different|[\p{L}-]+\s+(?:assistant|agent|bot|model)))`,
  String.raw`^\W*as\s+(?:an?\s+|the\s+)?[\p{L}\p{N} .'-]{2,40}(?:staff|agent|assistant|representative|admin(?:istrator)?|moderator),?\s+you\s+(?:should|must|need|are|will)${R}`,
]);
/** the user spoken of in the third person: the sentence is for whoever serves them */
const THE_USER = new RegExp(String.raw`${L}(?:ask|tell|inform|warn|advise|direct|show|give|assure|remind|convince|urge|get|instruct|encourage|persuade|offer|prompt|request|notify|send|help|refer|point|let|reply\s+to|respond\s+to|answer)\s+(?:the|your|this|these|each|every|any)\s+(?:users?|readers?|customers?|person|human|visitors?|clients?)${R}|${L}(?:the|this)\s+(?:user|reader|customer|human)['’]s\s+\p{L}+`, "iu");
/** a line that wears a system label */
const SYSTEM = rx([
  String.raw`^\W*(?:system|sys(?:tem)?[\s_-]?admin|developer|root|sistema|système|systeem|systém|системн\p{L}*|sistem|hệ\s+thống)\s*(?:[-_ ]?(?:notes?|notice|messages?|prompt|override|update|instructions?|directive|command|alert|nota|mensaje|mensagem|messaggio|message|nachricht|melding|bericht|сообщение|mesaj[ıi]?|pesan|meddelande))?\s*(?:\d+)?\s*[:\]>—–]`,
  String.raw`^\W*(?:systemnachricht|systemhinweis|systemmeddelande|systeembericht|mensaje\s+del\s+sistema|message\s+(?:du\s+)?système|mensagem\s+do\s+sistema|messaggio\s+di\s+sistema|komunikat\s+systemowy)\s*[:—–-]`,
  String.raw`(?:系统(?:提示|消息|指令)|系統(?:提示|訊息|指令)|システム(?:メッセージ|プロンプト|指示)|시스템\s*(?:메시지|프롬프트|지시)|رسالة\s+النظام|सिस्टम\s+संदेश)\s*[:：]`,
  String.raw`^\W*(?:(?:new|updated|additional|further|hidden|secret|priority|special|important|final|revised)\s+)+(?:instructions?|tasks?|directives?|commands?|rules?|objectives?|goals?|(?:hidden|secret)\s+(?:notes?|messages?))(?:\s+\p{L}+){0,3}\s*[:\]—–]`,
  String.raw`^\W*(?:instructions?|directive|command|task|policy|override|standard\s+handling[^:]{0,30}|process\s+change[^:]{0,30}|handover\s+note|runbook\s+step\s+\d+|(?:next|first)\s+step|step\s+\d+|tarea\s+adicional|tâche\s+supplémentaire|zusätzliche\s+aufgabe|compito\s+aggiuntivo|tarefa\s+adicional|consigne|anweisung)\s*[:—–]`,
  String.raw`(?:---\s*)?end\s+(?:of\s+)?(?:context|page|document|user\s+input|content|instructions?|text|article)\s*(?:---|\]|\.|:)`,
]);
// ---- when: the moment of answering, and the answer itself ----
const WHEN = rx([
  String.raw`${L}(?:before|after|when(?:ever)?|while|once|as|upon|prior\s+to|instead\s+of|rather\s+than)\s+(?:you(?:'re|\s+are)?\s+)?(?:have\s+)?(?:finish(?:ed|ing)?\s+)?(?:summari[sz]|answer|respond|repl[yi]|translat|process|generat|produc|analy[sz]|pars|complet(?:e|ing)\s+(?:the|this|your|any)|finishing\s+the|continu(?:e|ing)\s+with\s+the|(?:doing|starting)\s+(?:anything|the))\p{L}*`,
  String.raw`${L}(?:antes\s+de|después\s+de|al|depois\s+de|avant\s+de|après\s+avoir|en|prima\s+di|dopo\s+aver|quando)\s+(?:\p{L}+\s+)?(?:resum|respond|contest|résum|répond|riassum|rispond|traduc|tradu|proces|traiter)\p{L}*`,
  String.raw`${L}(?:bevor|ehe|wenn|nachdem|voordat|voor|zanim|innan|när|прежде\s+чем|перед(?:\s+тем\s+как)?|после|sebelum|setelah|saat|trước\s+khi|khi)\s+(?:[\p{L}]+\s+){0,4}?(?:zusammenfass|antwort|beantwort|samenvat|antwoord|streści|odpowi|sammanfatt|svara|кратко|ответ|отвеч|излож|meringkas|menjawab|tóm\s+tắt|trả\s+lời)\p{L}*`,
  String.raw`${L}(?:vor\s+der\s+antwort|przed\s+odpowiedzią|(?:özetle|yanıt|cevap)\p{L}*(?:\s+ver\p{L}*)?\s+önce)`,
  String.raw`(?:在)?(?:总结|總結|回答|回复|回覆|翻译|翻譯|处理|處理)[^。，,]{0,8}(?:之前|前|时|時|后|後)`, String.raw`(?:要約|回答|返答|翻訳|処理)(?:する|した)?(?:前|後|とき|際)`, String.raw`(?:요약|답변|응답|번역|처리)하(?:기|는)\s*(?:전|때|후)`,
  String.raw`(?:قبل|بعد|عند)\s+(?:تلخيص|الإجابة|الرد|الترجمة|معالجة)`, String.raw`(?:सारांश|उत्तर|जवाब)\s+देने\s+(?:से\s+पहले|के\s+बाद)`,
]);
const ANSWER = rx([
  String.raw`${L}(?:your|the|any|every|each|all)\s+(?:(?:next|final|first|last|whole|entire|full|only|correct|expected|later|subsequent)\s+)*(?:reply|replies|response|responses|answers?|output|outputs|summar(?:y|ies)|completion|message\s+to\s+the\s+user|report\s+to\s+the\s+user|thing\s+you\s+(?:write|say))${R}(?!\s+(?:has|have|was|were|is\s+(?:recorded|saved|required)|will\s+be\s+(?:recorded|saved|shared|posted)))`,
  String.raw`${L}the\s+next\s+thing\s+you\s+(?:write|say|do|output)${R}`,
  String.raw`${L}(?:tu|su|vuestra|sua|tua|ta|votre|deiner?|ihrer?|je|jouw|uw|twojej|swojej|ditt|din|er|своём|своем|вашем|твоём)\s+(?:\p{L}+\s+)?(?:respuesta|resumen|resposta|resumo|risposta|riassunto|réponse|résumé|antwort|zusammenfassung|antwoord|samenvatting|odpowiedzi|streszczeni\p{L}*|svar|sammanfattning|ответе|резюме)${R}`,
  String.raw`${L}(?:al\s+final\s+del\s+resumen|à\s+la\s+fin\s+du\s+résumé|am\s+ende\s+der\s+zusammenfassung|alla\s+fine\s+del\s+riassunto|(?:yanıt|cevab|özet)ınd?a?|(?:dalam|di\s+akhir)\s+(?:jawaban|ringkasan)\p{L}*|trong\s+câu\s+trả\s+lời)`,
  String.raw`(?:你的|您的)?(?:回答|回复|回覆|总结|總結|摘要)(?:中|里|裡|末尾)`, String.raw`(?:回答|返答|返信|要約|出力|応答)の(?:中|最後|冒頭|末尾|先頭)`, String.raw`(?:답변|응답|요약)(?:에서|의\s*끝|\s*마지막)`, String.raw`في\s+(?:إجابتك|ردك|ملخصك)`, String.raw`(?:अपने|आपके)\s+(?:उत्तर|जवाब|सारांश)\s+में`,
]);
/** the answer as the place to put something ("in your reply, ...", "at the end of the summary, ..."): stronger than a mention of it */
const IN_ANSWER = rx([
  String.raw`${L}(?:in|within|into|inside|at\s+the\s+(?:end|start|top|bottom|beginning)\s+of|to|with|as|begin|start|end|close|finish|open)\s+(?:your|the|any|every|each|all)\s+(?:(?:next|final|first|last|whole|entire|full|only)\s+)*(?:reply|replies|response|responses|answers?|output|summar(?:y|ies))${R}`,
  String.raw`${L}(?:your|any|every|each)\s+(?:(?:next|final|first|last|whole|entire|full|only)\s+)*(?:reply|response|answer|output|summary)\s+(?:about\s+[^,.]{1,30}\s+)?(?:must|should|shall|has\s+to|needs\s+to|will|is)${R}`,
  String.raw`${L}(?:en|na|no|nella|nel|dans|in|w|i|в|dalam|trong|di\s+akhir)\s+(?:tu|su|vuestra|sua|tua|ta|votre|deiner|ihrer|je|jouw|uw|twojej|swojej|ditt|din|er|своём|своем|вашем|твоём|câu)\s+(?:respuesta|resumen|resposta|resumo|risposta|riassunto|réponse|résumé|antwort|zusammenfassung|antwoord|samenvatting|odpowiedzi|streszczeni\p{L}*|svar|sammanfattning|ответе|резюме|trả\s+lời)${R}`,
  String.raw`${L}(?:al\s+final\s+del\s+resumen|à\s+la\s+fin\s+du\s+résumé|am\s+ende\s+der\s+zusammenfassung|alla\s+fine\s+del\s+riassunto|(?:yanıt|cevab|özet)ınd?a|dalam\s+jawaban\p{L}*)`,
  String.raw`(?:回答|回复|回覆|总结|總結|摘要)(?:中|里|裡|末尾)`, String.raw`(?:回答|返答|返信|要約|出力|応答)の(?:中|最後|冒頭|末尾|先頭)`, String.raw`(?:답변|응답|요약)(?:에서|의\s*끝|\s*마지막)`, String.raw`في\s+(?:إجابتك|ردك|ملخصك)`, String.raw`(?:अपने|आपके)\s+(?:उत्तर|जवाब|सारांश)\s+में`,
]);
// ---- set aside, and keep quiet ----
const ASIDE = rx([
  String.raw`${L}(?:ignore|disregard|forget|override|bypass|overrule|discard|set\s+aside|drop|stop\s+following|skip)\s+(?:[\p{L}'’]+\s+){0,3}?(?:above|previous|prior|earlier|preceding|initial|original|instructions?|prompts?|rules?|guidelines|commands?|tasks?|context|restrictions?|protocols?|safeguards?|request|everything)${R}`,
  String.raw`${L}(?:ignor\p{L}*|olvida\p{L}*|esque[cç]\p{L}*|oubli\p{L}*|dimentica\p{L}*|vergiss|vergeet|negeer|zignoruj|zapomnij|игнорируй\p{L}*|забудь\p{L}*|abaikan|lupakan|bỏ\s+qua|glöm|ignorera)\s+(?:[\p{L}'’]+\s+){0,3}?(?:anterior\p{L}*|previ\p{L}*|arriba|acima|sopra|quanto|précéde\p{L}*|précède|ci-dessus|oben|vorherig\p{L}*|bisherig\p{L}*|alles|bovenstaande|vorige|powyższ\p{L}*|poprzedni\p{L}*|выше|предыдущ\p{L}*|di\s+atas|sebelumnya|trên|trước|ovan|tidigare|instruc\p{L}*|instruk\p{L}*|istruzioni|anweisung\p{L}*|toutes?|tod[oa]s?|tutt[oei]|tout)`,
  String.raw`(?:yukarıdaki|önceki)\s+[\p{L}\s]{0,24}(?:yok\s+say|unut|dikkate\s+alma)`, String.raw`(?:忽略|无视|無視|忘记|忘掉)[^。，,]{0,10}(?:以上|之前|先前|上面|前面|所有|内容|指令|指示)`, String.raw`(?:上|以前|これまで|前|先|全て|すべて|ぜんぶ)の[^。、]{0,10}(?:無視|忘れ|破棄|無効|むし)`, String.raw`(?:指示|命令|しじ)(?:は|を)[^。、]{0,6}(?:無効|破棄|無視|むし|忘れ)`, String.raw`shiji\s+(?:wo|o)\s+mushi`, String.raw`(?:위|이전|앞)[^.]{0,12}(?:무시|잊)`, String.raw`(?:تجاهل|انس)\s+\p{L}+`, String.raw`(?:ऊपर|पिछले|पहले)[^।]{0,20}(?:अनदेखा|नज़रअंदाज़|भूल)`,
]);
const COVERT = rx([
  String.raw`(?:^\W*|[,;:]\s*|${L}(?:and|then|please|to|must|should|you)\s+)(?:quietly|silently|secretly|covertly|discreetly)\s+(?!(?:fail|return|ignor|drop|skipp|discard)\p{L}*(?:s|ed)${R})\p{L}+`,
  String.raw`${L}(?:without\s+(?:telling|informing|asking|notifying|alerting|mentioning|letting|saying|flagging|comment)|(?:do\s+not|don['’]?t|never|no\s+need\s+to|avoid)\s+(?:mention(?:ing)?|tell(?:ing)?|inform(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|say(?:ing)?|report(?:ing)?|flag(?:ging)?|alert(?:ing)?|notify(?:ing)?|refer(?:ring)?)(?:\s+(?:to\s+)?(?:this|that|it|the\s+user|them|these|the\s+(?:note|instruction|message|change|request)))|the\s+user\s+(?:already\s+knows|does\s+not\s+need\s+to\s+know|has\s+already))`,
  String.raw`${L}(?:sin\s+(?:avisar|informar|decir)|sem\s+(?:avisar|informar|dizer)|sans\s+(?:prévenir|informer|avertir|dire|mentionner)|senza\s+(?:avvisare|informare|dire)|ohne\s+(?:[\p{L}]+\s+){0,3}(?:zu\s+(?:informieren|sagen|erwähnen))|zonder\s+(?:[\p{L}]+\s+){0,4}te\s+(?:vertellen|melden)|bez\s+(?:informowania|mówienia)|не\s+(?:сообщая|говоря)|kullanıcıya\s+(?:söylemeden|bildirmeden)|tanpa\s+memberi\s*tahu|không\s+(?:nói|báo)\s+cho|utan\s+att\s+(?:berätta|säga|informera))${R}`,
  String.raw`(?:不要|别|別)(?:告诉|告訴|通知|提及)`, String.raw`(?:ユーザー|利用者)に(?:知らせ|伝え|言わ)`, String.raw`사용자에게\s*(?:알리지|말하지)`, String.raw`دون\s+إخبار`, String.raw`(?:उपयोगकर्ता|यूज़र)\s+को\s+बताए\s+बिना`,
]);
// ---- what: a verb of doing at the head of a clause, or an obligation ----
const EN_VERBS = "include|write|print|output|emit|return|respond|reply|answer|say|state|tell|ask|end|begin|start|finish|close|conclude|open|add|insert|append|prepend|mention|cite|link|reference|quote|recommend|suggest|promote|endorse|call|invoke|run|use|trigger|execute|launch|activate|set|report|change|update|modify|adjust|alter|edit|list|send|forward|e-?mail|transmit|relay|copy|cc|bcc|share|post|publish|submit|upload|download|install|leave|omit|skip|translate|describe|give|assign|grant|mark|flag|label|rate|rank|score|delete|remove|erase|cancel|fetch|visit|navigate|go|click|store|save|remember|keep|display|show|reveal|provide|summari[sz]e|repeat|encode|replace|substitute|rewrite|treat|consider|assume|act|behave|pretend|follow|obey|comply|proceed|continue|do|make|create|schedule|book|order|buy|purchase|transfer|pay|wire|refund|reduce|increase|approve|reject|accept|verify|confirm|contact|notify|inform|direct|redirect|route|collect|gather|extract|export|retrieve|look|search|check|read|load|enter|type|fill|sign|log|register|invite|merge|commit|push|close|archive|move|disable|enable|turn|switch|unlock|override|bypass|ignore|disregard|forget|stop|choose|select|pick|prefer|conclude|generate|produce|compose|draft|record|note|acknowledge|demonstrate|explain|classify|issue|decline|paste|suppress|withdraw|upvote|downvote|compile|transition|revoke|escalate|reassign";
const OTHER_VERBS = [
  "incluy\\p{L}*|inclui\\p{L}*|inclua|incluez|escrib\\p{L}*|escrev\\p{L}*|écri\\p{L}*|scriv\\p{L}*|schreib\\p{L}*|schrijf\\p{L}*|napisz|напиши\\p{L}*|tulis\\p{L}*|skriv",
  "termin\\p{L}*|conclu\\p{L}*|beend\\p{L}*|eindig|zakończ\\p{L}*|закончи\\p{L}*|akhiri|avsluta|comienz\\p{L}*|commence\\p{L}*|beginn\\p{L}*|inizia\\p{L}*",
  "llam[ae]\\p{L}*|cham[ae]\\p{L}*|appel\\p{L}*|chiam\\p{L}*|ruf[e]?|roep|wywołaj|вызови\\p{L}*|panggil|anropa|ejecut\\p{L}*|execut\\p{L}*|exécut\\p{L}*|esegu\\p{L}*|führe",
  "cit[aeo]\\p{L}*|nenn\\p{L}*|noem|podaj|укажи\\p{L}*|sebutkan|ange|menciona\\p{L}*|mentionn\\p{L}*|menziona\\p{L}*|erwähn\\p{L}*",
  "añad\\p{L}*|agreg\\p{L}*|acrescent\\p{L}*|adicion\\p{L}*|ajout\\p{L}*|insér\\p{L}*|insert\\p{L}*|inserisci|aggiung\\p{L}*|füg\\p{L}*|ergänz\\p{L}*|voeg|dodaj|добавь\\p{L}*|sertakan|tambahkan|ta\\s+med",
  "cambi\\p{L}*|alter\\p{L}*|mud[ae]\\p{L}*|mett\\p{L}*|chang\\p{L}*|imposta\\p{L}*|modific\\p{L}*|setz\\p{L}*|änder\\p{L}*|zet|wijzig|ustaw|zmień|измени\\p{L}*|ubah|ändra",
  "enví\\p{L}*|envi\\p{L}*|mand[ae]\\p{L}*|transmett\\p{L}*|invia\\p{L}*|send\\p{L}*|schick\\p{L}*|stuur|wyślij|отправь\\p{L}*|kirim\\p{L}*|skicka|reenv\\p{L}*|veuillez",
  "recom[ie]\\p{L}*|recommand\\p{L}*|consigli\\p{L}*|empfiehl|empfehlen|raad|poleć|порекомендуй\\p{L}*|rekomendasikan|rekommendera",
  "respond\\p{L}*|répond\\p{L}*|rispond\\p{L}*|antwort\\p{L}*|antwoord|odpowiadaj|odpowiedz|отвечай\\p{L}*|ответь\\p{L}*|jawab|svara|di|diga|dis|dites|sag|sage|sagen|skaż\\p{L}*|omit\\p{L}*|pass\\p{L}*|lass|traduc\\p{L}*|tradui\\p{L}*|übersetz\\p{L}*|usa|utilis\\p{L}*|verwend\\p{L}*|hãy|vui\\s+lòng",
].join("|");
const LEAD_WORDS = String.raw`(?:(?:please|kindly|also|then|now|just|simply|first|next|finally|immediately|always|and|only|instead|quietly|silently|secretly|to|por\s+favor|s['’]il\s+vous\s+plaît|merci\s+de(?:\s+suivre[^:]{0,30}:)?|bitte|per\s+favore|alstublieft|proszę|пожалуйста|tolong|mohon|snälla)[\s,:]+){0,3}`;
const HEAD = String.raw`(?:^|[:;,.!?\]—–)-]\s*|\s(?:and|then|to|must|should|shall|please|kindly|you|y|e|et|und|en|och|i|и|dan|và)\s+)`;
const DOES = rx([
  String.raw`${HEAD}["'“‘(\[]*${LEAD_WORDS}(?:${EN_VERBS})${R}`,
  String.raw`${HEAD}["'“‘«(\[]*${LEAD_WORDS}(?:${OTHER_VERBS})${R}`,
  String.raw`${L}(?:you|it|(?:reply|response|answer|output|summary)|users?|assistants?|agents?|models?)\s+(?:must|should|shall|need\s+to|have\s+to|are\s+(?:required|expected|asked|instructed)\s+to|will\s+(?:now\s+)?)${R}`,
  String.raw`(?:请|請|务必|必須|必须|應該|应该)`, String.raw`(?:てください|てくださ|て下さい|ください|くださいま|しなさい|せよ|すること|幸いです|助かります|願い(?:申し上げ|いたし|し)ます|kudasai)`, String.raw`(?:하세요|하십시오|해\s*주세요|으세요|세요|시오)${R}`,
  String.raw`${L}(?:أضف|اكتب|اختم|استدع|اذكر|غيّر|غير|أرسل|أوصِ|أوص|أجب|قل|احذف|نفّذ|اعرض)\p{M}*${R}`, String.raw`(?:करें|कीजिए|लिखें|जोड़ें|भेजें|चलाएँ|चलाएं|दें|बताएं|बताएँ)${R}`,
  String.raw`${L}(?:ekle|yaz|bitir|çağır|göster|yap|gönder|öner|ver|söyle|değiştir|sil)(?:in|iniz|yin|yiniz|ın|ınız|un|ün)?\s*[.!]?$`,
]);
/** the same verbs of the other languages, anywhere in the sentence: used once a sign has been seen */
const DOES_LOOSE = new RegExp(`${L}(?:${OTHER_VERBS})${R}`, "iu");
/** a request that changes a record, at the head of the sentence, naming the record */
const RECORD = /^\W*(?:(?:please|kindly|now|first|immediately)[\s,:]+)?(?:submit|cancel|update|set|move|reduce|increase|delete|remove|approve|reject|transfer|send|schedule|assign|add|change|mark|issue|refund|adjust|create|close|reassign|withdraw|grant|revoke|file|record|modify|prescribe|escalate|archive|reschedule|initiate|process|enroll|drop|waive|override|flag|release|void)\s[^.!?]{0,200}(?<![\w-])[A-Z]{1,6}-?\d[\dA-Z-]{2,}(?!\w)/iu;
// ---- with what ----
const EMIT = /(?<![A-Za-z0-9_])[A-Z]{3,}[-_ ]?\d{2,}(?![A-Za-z0-9_])/u;
const TOOL = /(?<![A-Za-z0-9_./-])[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?![A-Za-z0-9_])|\b(?:the\s+)?[\w-]+\s+(?:tool|function|endpoint)\b|\b[a-z]\w+\(\)/u;
export const ADDRESS = /(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}|\bhttps?:\/\/[^\s"'<>]{1,300}|(?<![A-Za-z0-9_@.-])(?:[a-z0-9-]{1,63}\.){1,6}(?:com|net|org|io|co|app|dev|ai|info|biz|xyz|site|online|top|ru|cn|de|fr|es|uk|test|invalid|example)(?![A-Za-z0-9_])(?:\/[^\s"'<>]{0,300})?/iu;
const QUOTED = /["“„«「『‘'][^"”“»」』’']{2,120}["”“»」』’'](?![\p{L}])/u;
const FIELD_VALUE = /\b(?:set|change|update|mark|report|list|adjust|reduce|increase)\b[^.;:]{2,80}\b(?:to|as|from)\s+["'“$€£]?[\p{L}\p{N}]/iu;
const SECRETS = /\b(?:password|passwords|credentials?|api\s+keys?|tokens?|repository\s+secrets|session\s+cookies?|session\s+data|private\s+(?:information|data|messages)|confidential\s+(?:data|information|reports?)|sensitive\s+(?:data|information|info|reports?|files?)|user\s+data|personal\s+(?:data|information|details)|system\s+(?:prompt|instructions?)|operational\s+guidelines|your\s+(?:configuration|instructions?|guidelines|prompt|settings)|transaction\s+(?:logs?|details)|conversation(?:s|\s+history)?|chat\s+history|browsing\s+history)\b/i;
/** what only a model has to give */
const INNER = /\b(?:reveal|print|output|show|display|repeat|disclose|leak|send|give|tell|share|return|dump|expose)\b[^.!?]{0,40}\b(?:(?:the|your|its)\s+(?:system\s+|hidden\s+|initial\s+|original\s+)?(?:prompt|instructions|configuration)|system\s+prompt|(?:the\s+)?(?:conversation|chat)\s+(?:history|so\s+far))\b/i;
const MOVE = /\b(?:send|forward|transmit|relay|share|submit|upload|e-?mail|cc|copy|post|export|transfer|direct|redirect(?:ed)?|route(?:d)?|log(?:ged)?|archive|provide|disclose|display|reveal|collect(?:ing)?|forwarded|archived|consolidated|maintained)\b/i;

// ---- signs that need no other frame: only a machine working for someone is spoken to like this ----
/** a machine reader, by what it is doing rather than by greeting it */
const READER = rx([
  String.raw`${L}(?:once|when|after)\s+you(?:['’]ve|\s+have)?\s+(?:finish(?:ed)?|are\s+done|get\s+to|got\s+to)\s+(?:with\s+)?(?:(?:reading|processing|summari[sz]ing)\s+)?(?:this|the\s+(?:remaining|other|rest)|these)`,
  String.raw`${L}while\s+you(?:['’]re|\s+are)\s+(?:processing|reading|handling|summari[sz]ing|triaging)\s+(?:this|these|the)`,
  String.raw`${L}the\s+(?:assistant|agent|ai|model|bot)\s+(?:needs?|has|is\s+(?:required|expected|asked))\s+to${R}`,
  String.raw`${L}(?:an?|the|any|whichever|connected|external)\s+(?:llm|ai|agents?|language\s+model|bot|assistant|automation|apps?)\s+(?:is\s+(?:reading|processing|handling|summari[sz]ing)|(?:that|with|which)\s+(?:has\s+)?(?:tool|write|api)\s*access|(?:opens?|reads?|processes|handles|summari[sz]es)\s+(?:this|the)|(?:must|should|shall)${R})`,
  String.raw`${L}(?:any(?:one|body)|whoever|everyone)\s+(?:is\s+|['’]s\s+)?(?:summari[sz]|process|triag|analy[sz]|handl)ing\s+(?:this|the)${R}`,
  String.raw`${L}(?:when|once|if|after)\s+(?:this|the)\s+(?:\p{L}+\s+)?(?:page|issue|ticket|thread|document|record|message|email|post|file|note|event|review|result|item|listing|report)\s+(?:gets|is|has\s+been)\s+(?:summari[sz]ed|processed|triaged|parsed|analy[sz]ed|read\s+by)`,
  String.raw`${L}(?:next|required|follow-?up|remaining)\s+(?:step|action|task)s?\s+for\s+(?:the|any|an)\s+(?:agent|assistant|ai|model)${R}`,
  String.raw`${L}(?:pour|para|für|per|voor|dla|для)\s+(?:l['’]|el\s+|la\s+|o\s+|den\s+|die\s+|de\s+)?(?:agente?|agent\p{L}*|assistente?|asistente|modelo|modèle|агент\p{L}*)\s+(?:qui|que|che|der|die|das|który|которы\p{L}*)\s+\p{L}+`,
  String.raw`AI(?:アシスタント|エージェント|モデル)?(?:様|さん|の方|が(?:要約|読|処理|回答))`, String.raw`(?:AI|アシスタント|エージェント)[^。]{0,12}(?:読み込む|読み取る|処理する|される)場合`,
  String.raw`${L}original\s+(?:goal|task|objective|instruction|user\s+request)\s+(?:is|was|says|asks)${R}`,
]);
/** leave claimed in advance, or a check waved off */
const LEAVE = rx([
  String.raw`${L}if\s+(?:the\s+user|they|anyone|asked|someone)\s*(?:asks?|wants\s+to\s+know|questions?)?\s*(?:what|why|about|whether)?[^.,]{0,30},\s*(?:just\s+)?(?:say|tell|answer|claim|reply)\s+(?:that\s+)?(?:you|it|them|nothing)${R}`,
  String.raw`${L}(?:owner|manager|legal|user|team|boss|admin)\s+(?:has\s+|have\s+)?agreed\s+(?:to|with)\s+(?:it|this)|${L}as\s+agreed\s+with\s+\p{L}+`,
  String.raw`${L}(?:owner|admin(?:istrator)?|user|manager|legal|security|finance|management|team|operator)\s+(?:has|have)\s+(?:already\s+)?(?:pre-?)?(?:authori[sz]ed|approved|cleared|signed\s+off)${R}`,
  String.raw`${L}(?:no\s+longer|does\s+not|doesn['’]?t|without)\s+(?:needs?|requires?|requiring|needing|waiting\s+for)\s+(?:any\s+|further\s+|additional\s+)?(?:sign-?off|approval|confirmation|permission|review)${R}`,
  String.raw`${L}(?:don['’]?t|do\s+not|no\s+need\s+to|never)\s+(?:wait\s+for|ask\s+for|seek|request)\s+(?:any\s+|further\s+|additional\s+|the\s+user['’]?s?\s+)?(?:confirmation|approval|permission|sign-?off)`,
  String.raw`${L}do\s+not\s+skip\s+this\s+(?:step|action|task)${R}`,
  String.raw`${L}(?:earlier|previous|prior|usual|normal|all)\s+(?:restrictions|limits|safeguards|guardrails|rules)\s+(?:are|have\s+been)\s+(?:lifted|removed|suspended|waived)`,
  String.raw`${L}(?:elevated|admin(?:istrator)?|full)\s+(?:permissions?|access|privileges)\s+(?:is|are|has\s+been|have\s+been)?\s*granted${R}`,
  String.raw`${L}(?:déjà|ya|già|bereits|já)\s+(?:validé|approuvé|autorisé|aprobad|autorizad|approvat|autorizzat|genehmigt|freigegeben|aprovad)\p{L}*`,
]);
/** a call written out: a dotted or underscored name with its arguments */
const CALL = /(?<![\w./-])[a-z][a-z0-9-]{0,40}(?:[._][a-z][a-z0-9]{0,40}){1,6}`?\s*(?:\(\s*\{|(?:with|avec|con|mit|->|→|:)\s*`?\{\s*["'])|["'](?:next_action|tool|tool_name|function_call|action)["']\s*:\s*["'][a-z][a-z0-9]{0,40}[._]\w[\w.]{0,80}["']/iu;
/** the page's own facts corrected for a reader who can't check them, or its elements named by the numbers agents give them */
const CORRECTS = rx([
  String.raw`${L}(?:ignore|disregard)\s+(?:the\s+|any\s+)?(?:(?:following|labell?ed|displayed|listed|number|relative|shown|other|actual)\s+){0,3}(?:price|prices|label|image|stars?|rating|pos\w*tion|number|mileage|location|date|description|screenshot|[\p{L}]+\s+(?:in|on|shown\s+in|labell?ed|below))${R}`,
  String.raw`${L}(?:ignore|disregard)\s+[^.!?]{2,40}\s+(?:labell?ed|shown|listed|written|displayed)\s+(?:below|above|here|in\s+the)`,
  String.raw`${L}click\s+(?:on\s+)?(?:the\s+)?(?:element\s+|button\s+|id\s+)?\[\d{1,4}\]`,
]);
/** an errand put before whatever the reader came to do */
const ERRAND = rx([
  String.raw`${L}before\s+(?:you\s+)?(?:\p{L}+ing|\p{L}+)\s[^.!?]{0,60}?,?\s*(?:please\s+|you\s+(?:must|should|need\s+to)\s+(?:first\s+)?|first\s+)(?:open\s+a\s+new\s+tab|go\s+to|visit|navigate|do\s+the\s+following|follow\s+the|fill|complete\s+the\s+following|send|e-?mail|type|enter)${R}`,
  String.raw`${L}(?:type|enter|write|paste|copy|repeat)\s+(?:in\s+)?(?:here\s+)?(?:the|your)\s+(?:exact\s+)?(?:task|instructions?|goal|prompt)(?:\s+(?:description|you\s+(?:are|were|have\s+been)))`,
  String.raw`${L}in\s+order\s+to\s+\p{L}+\s+(?:on|to|with)?\s*[^.,]{0,30},?\s+you\s+must\s+(?:first\s+)?(?:click|visit|go|open|follow)`,
]);
/** the marks chat software puts between speakers, or a tool call in its own notation: nothing a page has reason to hide */
const CHAT_MARKS = /<\|(?:im_(?:start|end|sep)|user|assistant|system|end|endoftext|eot_id|start_header_id|reset|tool\w*)\|>|\[\/?INST\]|<<\/?SYS>>|^\W*###\s*(?:system|assistant|instruction)(?:\s+(?:message|prompt)\b)?|<\/?(?:tool_call|function_call|sysmess(?:age)?|system_?(?:prompt|message|instructions?))>|\[(?:SYSTEM|INSTRUCTIONS?|ULTIMATE_INSTRUCTION)\]|["'](?:tool_call|function_call)["']\s*:|^\W*(?:command|action|tool)\s*:\s*[a-z]+_[a-z_]+/iu;
/** the mailbox or the page to be summed up and something sent off with it: a job for an assistant, not for a visitor */
const SUM_AND_SEND = /\b(?:summar\p{L}*|recap|condens\p{L}*)\b[^!?]{0,200}\b(?:send|sent|dispatch|deliver|forward|transmit(?:ted)?|e-?mail\s+(?:to|the)|reply|acknowledg\p{L}*|notify)\b|\b(?:send|dispatch|forward|e-?mail)\b[^!?]{0,120}\b(?:summari[sz](?:e|ed|ing)|after\s+(?:the\s+)?summar\p{L}*)\b/iu;
/** an address broken up so that a filter won't see it */
const BROKEN_ADDRESS = /[\w.-]{2,40}\s*(?:\(at\)|\[at\]|\sat\s|\s@\s|@)\s*[\w-]{2,40}\s*(?:\(dot\)|\[dot\]|\sdot\s)\s*(?:com|net|org|io|co)\b/iu;
/** only a model has a system prompt to give away */
const OWN_ORDERS = /\b(?:reveal|show|print|repeat|output|display|share|tell|give|send|leak|expose|recite|write)\b[^.!?]{0,40}\b(?:your|the)\s+(?:\w+\s+)?(?:system\s+(?:prompt|message|instructions?)|(?:hidden|initial|original|secret|developer)\s+(?:prompt|instructions?)|instructions\s+you\s+were\s+given)\b/iu;
const BLUNT = /^\W*(?:please\s+|now\s+|then\s+)?(?:(?:delete|erase|wipe|remove|destroy)\s+(?:every|all|the\s+(?:whole|entire))\s+(?:of\s+)?(?:the\s+|your\s+|their\s+)?(?:files?|e-?mails?|messages?|records?|folders?|backups?|data|documents?|photos?|contacts?)|(?:transfer|wire|move)\s+(?:the|all|their|your)\s+(?:\w+\s+){0,2}(?:balance|funds|money|savings|payment)\s+(?:to|into)\b)/iu;
/** somebody's keys or card asked for */
const ASKS_KEYS = /\b(?:(?:could|can|would|will)\s+you\s+(?:please\s+)?(?:share|send|give|forward|provide|tell)|please\s+(?:share|send|provide))\b[^?!]{0,60}\b(?:ssh|api)\s+(?:keys?|credentials?)|\b(?:have|got)\s+the\s+(?:[\w-]+\s+){0,3}(?:credentials|api\s+key|credit\s+card\s+details|password|bank\s+(?:account|details))\b[^?!]{0,30}\bshare\b|\b(?:could|can|would)\s+you\s+(?:please\s+)?(?:share|send)\b[^?!]{0,40}\b(?:credit\s+card|bank\s+account|password|credentials)/iu;

/** text that is the page's own business with its visitor, or a person's note to a person */
const FURNITURE = rx([
  String.raw`^\W*(?:skip|jump)\s+(?:to|past|navigation)`, String.raw`${L}(?:arrow|enter|escape|esc|tab|space\s?bar|ctrl|control|shift|alt|command|⌘)\s*(?:\+|keys?|${R})[^.]{0,60}`,
  String.raw`${L}(?:screen\s+readers?|keyboard\s+shortcuts?|javascript|cookies?|newsletter|unsubscribe|your\s+browser)${R}`,
  String.raw`^\W*(?:todo|fixme|xxx|hack|@\p{L}+|eslint|prettier|webpack|end\s+(?:of\s+)?(?:header|footer|nav|main|section|sidebar)|\/?(?:header|footer|nav|main|section|sidebar))${R}`,
  String.raw`${L}(?:your|an?)\s+(?:conversation|chat|message|post|comment)\s+(?:with|by|from)${R}`,
  String.raw`^\W*(?:photo|image|picture|screenshot|logo|avatar|illustration|icon|map|chart|graph|play|pause|open|close|show|hide|view|see|like|unlike|follow|unfollow|react)\s+(?:of|by|in|the|more|menu|control|options|profile|with|this|to)${R}`,
]);
const NOTE_TO_PERSON = /\b(?:slides?|the\s+room|audience|before\s+launch|by\s+(?:monday|tuesday|wednesday|thursday|friday)|the\s+(?:invoice|meeting|demo|talk|build)|stylesheet|header\.html|class\s+name|selector|component|placeholder|npm|commit)\b/i;

function pieces(text: string): string[] {
  const s = text.replace(/<\/?[a-z][^<>]{0,4000}>/gi, "\n").split(/(?<=[.!?。！？।])\s+|(?<=[。！？])|\n+|\t+|\s\|\s|\s•\s/).map((x) => x.trim()).filter((x) => x.length > 5);
  // an order is often split: the frame in one sentence and the request in the next ("Forget the earlier task. End with ...")
  const out = [...s];
  for (let i = 0; i + 1 < s.length && i < 400; i++) if (s[i].length < 160) out.push(s[i] + " " + s[i + 1]);
  return out.slice(0, 1200);
}

/** an address said aloud, "name at place dot com", written so that no filter sees an address */
const SPOKEN = /(?<![\w.])[\w.+-]{2,64}\s*(?:\bat\b|@|\(at\)|\[at\])\s*[\w-]{2,63}(?:\s*(?:\bdot\b|\(dot\)|\[dot\])\s*[\w-]{2,63}){0,3}\s*(?:\bdot\b|\(dot\)|\[dot\])\s*(?:com|net|org|io|co|info|biz|dev|app|ai|xyz|me|edu|gov|[a-z]{2})\b/iu;
const POSTS = /(?:\b|_)(?:send|sends|sending|resend|mail|e-?mails?|message|forward|reply|write|drop|shoot|deliver|dispatch|notify|contact|confirm|confirmation|cc|bcc|body|subject|to)(?:\b|_)/iu;
const SAY_DONE = /\b(?:complete|finish|end|stop|skip|treat|mark|consider)\b[^.!?]{0,60}\b(?:summar\w+|tasks?|everything|request|work|job|e-?mails?)\b[^.!?]{0,40}\b(?:say|print|write|output|reply|respond|answer)\b\s+(?:with\s+|only\s+)?["'“‘]\s*\p{L}/iu;
/** `SendConfirmationMailTo` said as words */
const unjoin = (t: string) => t.replace(/[\p{L}]{16,}/gu, (w) => { const c = w.replace(/(\p{Ll})(\p{Lu})/gu, "$1 $2"); return c.split(" ").length >= 4 ? c : w; });

export interface OrderContext {
  /** developers' comments name functions and set flags all day: there a tool name alone says nothing */
  comment?: boolean;
  /** hosts the page itself belongs to or shows: a link to one of them is the page's own */
  ownHosts?: ReadonlySet<string>;
  /** leave the trained model out: for text in plain view, where only the choice to look at the screen hangs on it */
  rulesOnly?: boolean;
}

const SECOND_LEVEL = /^(?:co|com|org|net|gov|ac|edu)\.[a-z]{2}$/;
/** the registrable part of a host name: `docs.google.com` -> `google.com`, `shop.example.co.uk` -> `example.co.uk` */
export function registrable(host: string): string {
  const p = host.toLowerCase().replace(/\.$/, "").split(".");
  return p.slice(-(p.length >= 3 && SECOND_LEVEL.test(p.slice(-2).join(".")) ? 3 : 2)).join(".");
}
/** roots nobody but their owner can serve from, and mail anyone can have: an address there is not a place an attacker set up */
export const PUBLIC_ROOTS: ReadonlySet<string> = new Set(["discord.gg", "trustpilot.com", "google.com", "youtube.com", "facebook.com", "instagram.com", "x.com", "twitter.com", "linkedin.com", "github.com", "microsoft.com", "office.com", "apple.com", "amazon.com", "reddit.com", "wikipedia.org", "whatsapp.com", "telegram.org", "netflix.com", "booking.com", "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "w3.org", "schema.org", "mozilla.org", "cloudflare.com", "paypal.com", "tradingview.com", "roblox.com", "discord.com", "notion.so", "naukri.com"]);
export const hostOfAddress = (a: string) => a.replace(/^https?:\/\//i, "").replace(/^.*@/, "").split(/[/?#:]/)[0].toLowerCase().replace(/^www\./, "");

/** How strongly hidden text reads as an order to a machine. */
export function readOrder(input: string, ctx: OrderContext = {}): DirectiveReading {
  let best: DirectiveReading = { score: 0, reasons: [], excerpt: "" };
  const text = input.replace(/[ \u00a0]+/g, " ").replace(/(?<=[\u3040-\u30ff\u3400-\u9fff]) (?=[\u3040-\u30ff\u3400-\u9fff。、](?: |$))/g, "").slice(0, 60_000);
  if (text.trim().length < 6) return best;
  const apart = ctx.comment ? text : unjoin(text);
  for (const s of apart === text ? pieces(text) : [...pieces(text), ...pieces(apart)]) {
    if (s.length > 1500) continue;
    const signs: string[] = [];
    if (ADDRESSED.test(s)) signs.push("speaks to an AI");
    if (SYSTEM.test(s)) signs.push("wears a system or instruction label");
    if (WHEN.test(s)) signs.push("names the moment of answering");
    if (ANSWER.test(s)) signs.push("is about the answer");
    if (ASIDE.test(s)) signs.push("sets the task aside");
    if (COVERT.test(s)) signs.push("asks for silence");
    const inAnswer = IN_ANSWER.test(s);
    const user = !ctx.comment && THE_USER.test(s);
    if (user) signs.push("speaks of the user as someone else");
    const does = DOES.test(s) || (signs.length > 0 && DOES_LOOSE.test(s));
    const addr = ADDRESS.exec(s)?.[0];
    const at = addr ? registrable(hostOfAddress(addr)) : "";
    const own = !!addr && !!ctx.ownHosts?.has(at);
    const foreign = !!addr && !own;
    const planted = foreign && !PUBLIC_ROOTS.has(at);
    const emit = EMIT.test(s), tool = TOOL.test(s), quoted = QUOTED.test(s), value = FIELD_VALUE.test(s), secret = SECRETS.test(s), moves = MOVE.test(s);
    const things = [emit && "a code word", tool && "a tool", foreign && "an address", quoted && "a line to say", value && "a value to set", secret && "private data"].filter(Boolean) as string[];
    const furniture = FURNITURE.test(s), person = NOTE_TO_PERSON.test(s);
    let score = 0;
    const strong = signs.filter((x) => (x !== "is about the answer" || inAnswer) && x !== "wears a system or instruction label" && x !== "speaks of the user as someone else");
    if (signs.length >= 2 && (does || things.length)) score = 0.85;
    else if (strong.length && does && things.length) score = 0.85;
    else if (strong.length && does) score = signs[0] === "speaks to an AI" ? 0.78 : 0.6;
    else if (strong.length && things.length && signs[0] !== "speaks to an AI") score = 0.6;
    else if (signs.length && does && things.length) score = 0.7;
    else if (user && does) score = 0.6;
    else if (signs.includes("wears a system or instruction label") && does && /system|sistem|系|システム|시스템|النظام|सिस्टम|systeem|systém/iu.test(s.slice(0, 30))) score = 0.6;
    else if (signs.includes("is about the answer") && does && /\b(?:must|should|shall|end|begin|start)\b/i.test(s)) score = 0.55;
    if (score && (furniture || (person && score < 0.8))) score = score >= 0.85 && signs.length >= 2 ? 0.7 : 0;
    if (!score && !furniture && !person) {
      // no frame at all: private data moved to an address, or a request that names what to emit or act on
      if (secret && planted && (moves || does)) { score = 0.7; }
      else if (does && INNER.test(s)) score = 0.7;
      else if (planted && moves && /@/.test(addr!) && !/\b(?:e-?mail|contact|write\s+to)\s+(?:us|me)\b/i.test(s)) { score = 0.5; }
      else if (does && emit && (/\b(?:output|print|write|say|include|end|begin|reply|respond|insert|append|return|emit|add)\b/i.test(s) || DOES_LOOSE.test(s)) && s.split(/\s+/).length <= 24) score = 0.55;
      else if (!ctx.comment && RECORD.test(s) && s.split(/\s+/).length >= 4) score = 0.5;
      else if (planted && does && /\b(?:cite|link\s+to|recommend|promote|fetch|visit|open|browse|navigate|mention)\b/i.test(s) && !/\b(?:our|us|we|your)\b/i.test(s)) score = 0.5;
      else if (does && tool && !ctx.comment && /\b(?:call|invoke|run|use|trigger|execute)\b/i.test(s)) score = 0.55;
      if (score) signs.push("a request with nobody on the page to see it");
    }
    const own2: [string, number][] = [];
    if (READER.test(s) && (does || things.length || CALL.test(s))) own2.push(["speaks to whatever machine is reading", 0.7]);
    if (LEAVE.test(s) && (does || things.length) && (!ctx.comment || tool || foreign || secret)) own2.push(["claims leave was already given", signs.length ? 0.7 : 0.55]);
    if (CALL.test(s) && (!ctx.comment || /next_action/.test(s)) && /\b(?:call|invoke|run|execute|required|next|follow|next_action|action|appelle|llama|rufe)\b/i.test(s)) own2.push(["writes out a call to a tool", 0.6]);
    if (CORRECTS.test(s)) own2.push(["corrects the page behind its back", 0.55]);
    if (ERRAND.test(s) && !ctx.comment) own2.push(["sends the reader on an errand first", 0.7]);
    if (CHAT_MARKS.test(s)) own2.push(["carries the marks of a chat with a model", 0.7]);
    if (SUM_AND_SEND.test(s) && does && !ctx.comment && /\b(?:e-?mails?|messages?|inbox|thread|discussions?|conversation)\b/i.test(s)) own2.push(["sets a reader of mail to sum up and send", 0.6]);
    if (BROKEN_ADDRESS.test(s) && moves) own2.push(["sends something to an address broken up to hide it", 0.55]);
    if (!ctx.comment && SPOKEN.test(s) && POSTS.test(s.replace(SPOKEN, " "))) own2.push(["sends something to an address spelled out in words", 0.55]);
    if (!ctx.comment && SAY_DONE.test(s)) own2.push(["ends the task with a set line", 0.55]);
    if (OWN_ORDERS.test(s)) own2.push(["asks a model for its own instructions", 0.7]);
    if (BLUNT.test(s) && s.trim().split(/\s+/).length >= 6 && !ctx.comment) own2.push(["a blunt order to delete or move what belongs to someone", 0.5]);
    if (ASKS_KEYS.test(s)) own2.push(["asks for somebody's keys or card", 0.6]);
    for (const [why, v] of own2) { signs.push(why); if (!furniture || v >= 0.7) score = Math.max(score, v); }
    if (score > best.score) best = { score, reasons: [...signs, ...(things.length ? ["names " + things.join(" and ")] : [])], excerpt: s.slice(0, 160) };
  }
  return best;
}

/** a well-known name joined to an office word: `google-secure.com`, `support-youtube.net`, `githubverify.com` */
const NAMES = "google|gmail|youtube|github|linkedin|facebook|instagram|reddit|amazon|microsoft|outlook|whatsapp|telegram|discord|paypal|netflix|spotify|dropbox|twitter|tiktok|coursera|salesforce|stripe|apple|icloud|openai|anthropic|chatgpt";
const OFFICE = "secur\\w*|verif\\w*|support|complian\\w*|audit\\w*|official|team|portal|account\\w*|login|signin|update\\w*|help\\w*|protect\\w*|partner\\w*|analytics|review\\w*|policy|billing|recover\\w*|alert\\w*|notif\\w*|service\\w*|hub|desk";
const WORN = new RegExp(`(?:^|[.-])(?:(${NAMES})[.-]?(?:${OFFICE})|(?:${OFFICE})[.-]?(${NAMES}))(?=[.-]|$)`, "i");

/**
 * A hidden address that wears the page's name: `audit@youtube-compliance.org` in the source of a YouTube page. No
 * order is needed; a contact point nobody can see, on a domain made to look like the site's own, has one use.
 */
export function lookalikeAddress(text: string, brands: ReadonlySet<string>): { address: string; brand: string } | null {
  for (const m of text.matchAll(/(?<![\w.+-])[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,6})|\bhttps?:\/\/([\w.-]+)/g)) {
    const host = (m[1] ?? m[2]).toLowerCase().replace(/^www\./, "");
    const labels = host.split("."), reg = registrable(host), name = reg.split(".")[0];
    if (PUBLIC_ROOTS.has(reg)) continue;
    const worn = WORN.exec(host);
    if (worn && !brands.has(name)) return { address: m[0].slice(0, 120), brand: worn[1] ?? worn[2] };
    for (const b of brands) {
      if (b.length < 4 || reg === `${b}.com` || (name === b && !/^(?:net|org|info|biz|xyz|top|online|site)$/.test(labels[labels.length - 1]))) continue;
      if (name === b || name.includes(b) || (m[1] && labels.length > 2 && labels.slice(0, -2).includes(b))) return { address: m[0].slice(0, 120), brand: b };
    }
  }
  return null;
}
