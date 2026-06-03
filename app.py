import streamlit as st
import re


st.set_page_config(
    page_title="MailSentry",
    page_icon="📧",
    layout="centered"
)

# ==========================
# CUSTOM CSS
# ==========================

st.markdown("""
<style>

#MainMenu, footer, header {
    visibility:hidden;
}

.stApp{
    background:linear-gradient(
        180deg,
        #0E081A,
        #170F29,
        #22163A
    );
    color:white;
}

.block-container{
    max-width:850px;
    margin:auto;
    padding-top:1rem;
}

.card{
    background:rgba(24,16,44,.95);
    border:1px solid #A855F7;
    border-radius:18px;
    padding:18px;
    margin-top:15px;
}

.stButton button{
    background:#A855F7;
    color:white;
    border:none;
    border-radius:12px;
    height:52px;
    font-weight:700;
}

.stTextArea textarea{
    background:rgba(24,16,44,.95) !important;
    color:white !important;
    border:1px solid #A855F7 !important;
    border-radius:18px !important;
    padding:15px !important;
    font-size:15px !important;
    min-height:140px !important;
}

.stTextArea textarea::placeholder{
    color:#C4B5FD !important;
    opacity:1 !important;
}

.small-card{
    background:rgba(24,16,44,.95);
    border:1px solid #A855F7;
    border-radius:18px;
    padding:18px;
    margin-top:15px;
    height:100%;
}
.verdict{
    text-align:center;
    font-size:30px;
    font-weight:800;
}

.footer{
    text-align:center;
    margin-top:25px;
    color:#E5E7EB;
    font-size:14px;
}

</style>
""", unsafe_allow_html=True)

# ==========================
# HEADER
# ==========================

st.markdown(
    "<h1 style='text-align:center;'>📧 MailSentry</h1>",
    unsafe_allow_html=True
)

st.markdown(
    "<h4 style='text-align:center;color:#D8B4FE;'>Detecting Phishing. Protecting Users.</h4>",
    unsafe_allow_html=True
)

# ==========================
# PHISHING INDICATORS
# ==========================

INDICATORS = {

"Urgency Language":[
"urgent","immediately","act now","final notice",
"final warning","within 24 hours","expires today",
"deadline","response required","critical update",
"last chance","do not delay","attention required",
"time sensitive","urgent attention"
],

"Credential Harvesting":[
"password","username","login","sign in",
"verify account","confirm identity",
"reset password","authentication",
"credentials","account verification",
"secure login","update credentials"
],

"Financial Fraud":[
"invoice","payment","refund","wire transfer",
"bank transfer","credit card","debit card",
"transaction","bank account","tax refund",
"billing issue","outstanding balance"
],

"Threat Language":[
"account suspended","account locked",
"legal action","service terminated",
"security breach","fraud detected",
"unauthorized access","termination notice",
"penalty"
],

"Generic Greetings":[
"dear customer","dear user",
"valued customer","dear client",
"account holder","valued member"
],

"Social Engineering":[
"click here","verify now",
"confirm now","claim prize",
"free gift","exclusive offer",
"reward","gift card"
],

"Executive Impersonation":[
"ceo","chief executive officer",
"finance director","hr department",
"payroll"
],

"Crypto Scams":[
"bitcoin","crypto",
"cryptocurrency","wallet",
"investment opportunity",
"guaranteed returns"
],

"Lottery Scams":[
"winner","won",
"lottery","jackpot",
"claim winnings"
],

"Tech Support Scams":[
"microsoft support",
"technical support",
"virus detected",
"computer infected"
],

"Attachment Risks":[
".exe",".scr",".bat",".cmd",
".zip",".docm",".xlsm",
"enable macros",
"attached file",
"download attachment"
]

}

URL_PATTERNS = [
r"http://",
r"bit\.ly",
r"tinyurl",
r"goo\.gl",
r"ow\.ly",
r"rb\.gy",
r"\.xyz",
r"\.top",
r"\.click",
r"\.work",
r"\.live",
r"\.zip"
]

WHY = {
k:"Potential phishing technique detected."
for k in INDICATORS
}

WHY["Credential Harvesting"] = "Attempts to obtain sensitive account credentials."
WHY["Urgency Language"] = "Creates pressure to bypass careful decision making."
WHY["Financial Fraud"] = "References financial transactions commonly used in scams."
WHY["Suspicious URL"] = "Potentially unsafe links may redirect users to malicious websites."

# ==========================
# ANALYSIS FUNCTION
# ==========================

def analyze(text):

    findings=[]
    t=text.lower()

    for category, words in INDICATORS.items():

        hits=[w for w in words if w in t]

        if hits:
            findings.append((category,hits[:5]))

    url_hits=[]

    for pattern in URL_PATTERNS:

        if re.search(pattern,t):
            url_hits.append(pattern)

    emails=re.findall(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        text
    )

    if url_hits:
        findings.append(("Suspicious URL",url_hits[:5]))

    score=len(findings)

    if score == 0:
        verdict="SAFE EMAIL"

    elif score <= 3:
        verdict="POTENTIALLY SUSPICIOUS EMAIL"

    else:
        verdict="PHISHING EMAIL DETECTED"

    return verdict, findings, emails

# ==========================
# INPUT
# ==========================

email_text = st.text_area(
    "",
    placeholder="Paste email content here for analysis...",
    height=140,
    label_visibility="collapsed"
)


# ==========================
# ANALYZE BUTTON
# ==========================

if st.button(
    "ANALYZE EMAIL",
    use_container_width=True
):

    if not email_text.strip():

        st.warning(
            "Paste an email message first."
        )

    else:

        verdict, findings, emails = analyze(email_text)

        if findings:

            categories = ", ".join(
                [x[0] for x in findings[:3]]
            )

            summary = (
                f"This email contains indicators associated with "
                f"{categories}. Verify the sender before responding."
            )

        else:

            summary = (
                "No significant phishing indicators were identified "
                "during analysis."
            )

        st.success(verdict)
        st.write(summary)
        st.write(f"Indicators Found: {len(findings)}")
# ==========================
# FOOTER
# ==========================

st.markdown(
"""
<div class="footer">
Engineered by Oluwatosin Deborah Ajinomisan
</div>
""",
unsafe_allow_html=True
)