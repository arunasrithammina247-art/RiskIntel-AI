"""CVSS v3.1 base formula and canonical OWASP 2025 labels. No network access."""
import math
OWASP = dict(zip([f'A{i:02d}' for i in range(1,11)], ['Broken Access Control','Security Misconfiguration','Software Supply Chain Failures','Cryptographic Failures','Injection','Insecure Design','Authentication Failures','Software or Data Integrity Failures','Security Logging and Alerting Failures','Mishandling of Exceptional Conditions']))
OWASP_URL='https://top10.owasp.org/2025/'
CVSS_URL='https://www.first.org/cvss/v3.1/specification-document'

def cvss31(vector):
    if not isinstance(vector,str) or not vector.startswith('CVSS:3.1/'):
        raise ValueError('Expected CVSS v3.1 base vector')
    pairs=[p.split(':') for p in vector.split('/')[1:]]
    if any(len(p)!=2 for p in pairs): raise ValueError('Malformed vector')
    m=dict(pairs)
    if len(pairs)!=8 or set(m)!=set('AV AC PR UI S C I A'.split()): raise ValueError('Eight unique base metrics required')
    if m['S'] not in ('U','C'): raise ValueError('Invalid scope')
    av={'N':.85,'A':.62,'L':.55,'P':.2}[m['AV']]
    ac={'L':.77,'H':.44}[m['AC']]
    pr=({'N':.85,'L':.62,'H':.27} if m['S']=='U' else {'N':.85,'L':.68,'H':.5})[m['PR']]
    ui={'N':.85,'R':.62}[m['UI']]
    cia={'N':0,'L':.22,'H':.56}
    iss=1-math.prod(1-cia[m[x]] for x in ('C','I','A'))
    impact=6.42*iss if m['S']=='U' else 7.52*(iss-.029)-3.25*(iss-.02)**15
    if impact<=0:return 0.0
    base=min(10,(impact+8.22*av*ac*pr*ui)*(1 if m['S']=='U' else 1.08))
    # FIRST's five-decimal rounding safeguard before rounding up to one decimal.
    n=round(base*100000)
    return (n//10000+(n%10000!=0))/10

def apply_assessment(record, source, assessed, context):
    result=dict(record)
    if source.get('cvss_score') is not None:
        result['cvss_score']=source['cvss_score']; result['cvss_origin']='Source report (version as supplied)'
        result['cvss_vector']=source.get('cvss_vector')
    else:
        vector=assessed.get('cvss_vector')
        rationale=assessed.get('cvss_rationale')
        try:
            if not isinstance(rationale,str) or not rationale.strip(): raise ValueError('Missing rationale')
            result['cvss_score']=cvss31(vector); result['cvss_vector']=vector
            result['cvss_origin']='Estimated CVSS v3.1 base (analyst review required)'
        except (ValueError,KeyError,TypeError):
            result['cvss_score']=None; result['cvss_vector']=None; result['cvss_origin']='Insufficient evidence for defensible CVSS'
    result['cvss_rationale']=assessed.get('cvss_rationale') or 'No additional rationale available.'
    code=assessed.get('owasp_code')
    result['owasp_top_10']=f'{code}:2025 - {OWASP[code]}' if isinstance(code,str) and code in OWASP else 'Unclassified under OWASP Top 10:2025'
    result['owasp_rationale']=assessed.get('owasp_rationale') or 'Classification needs review.'
    business=assessed.get('business_analysis')
    result['business_analysis']={k: str(business.get(k) or 'Not established') for k in ('affected_process','financial','operations','data_and_compliance','reputation','assumptions','recommended_action')} if isinstance(business,dict) else {}
    result['business_analysis_basis']='User-provided context' if context else 'Conditional impact inferred from report; no organizational context supplied'
    return result
