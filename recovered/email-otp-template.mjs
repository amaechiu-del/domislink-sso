// Internal renderer only. OTP issuance, expiry and consumption remain owned by identity service.
export function renderIdentityEmail(template,code){
 if(typeof code!=='string'||!/^\d{6}$/.test(code))throw Error('invalid_otp');
 if(template==='identity_verification')return {subject:'DomisLink verification code',text:'Your DomisLink verification code is '+code+'. It expires in 10 minutes. Do not share this code.'};
 if(template==='identity_recovery')return {subject:'DomisLink account recovery code',text:'Your DomisLink account recovery code is '+code+'. It expires in 10 minutes. Do not share this code. If you did not request recovery, ignore this message.'};
 throw Error('email_template_forbidden');
}
