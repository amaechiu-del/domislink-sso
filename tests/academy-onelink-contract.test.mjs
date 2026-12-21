import test from "node:test";
import assert from "node:assert/strict";
import {pathToFileURL} from "node:url";
import {resolve} from "node:path";
import {stagingAcademyCandidate,STAGING_ISSUER} from "../sdk/academy-staging-userinfo.mjs";
test("both proposed clients conform to pinned OneLink registry and PKCE; disabled by default",{skip:!process.env.ONELINK_ROOT},async()=>{
 const root=resolve(process.env.ONELINK_ROOT);
 const {ApplicationRegistry,validateClient}=await import(pathToFileURL(resolve(root,"shared/onelink/application-registry.mjs")));
 const {createAuthorizationRequest,pkceChallenge}=await import(pathToFileURL(resolve(root,"shared/onelink/oidc-contract.mjs")));
 for(const app of ["high-school","aviation-academy"]){
  const c=stagingAcademyCandidate(app),input={clientId:c.clientId,owner:app,redirectUris:[c.redirectUri],allowedScopes:["openid"],enabled:false};
  assert.equal(validateClient(input).enabled,false);
  const disabled=new ApplicationRegistry([input]);
  await assert.rejects(createAuthorizationRequest({registry:disabled,clientId:c.clientId,redirectUri:c.redirectUri,issuer:STAGING_ISSUER}));
  const fixture=new ApplicationRegistry([{...input,enabled:true}]);
  const request=await createAuthorizationRequest({registry:fixture,clientId:c.clientId,redirectUri:c.redirectUri,issuer:STAGING_ISSUER});
  const url=new URL(request.authorizationUrl);
  assert.equal(url.origin,STAGING_ISSUER);assert.equal(url.searchParams.get("redirect_uri"),c.redirectUri);assert.equal(url.searchParams.get("code_challenge"),await pkceChallenge(request.verifier));
 }
});
