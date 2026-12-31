import {WorkerEntrypoint} from 'cloudflare:workers';
import worker from './recovered/index.js';
import { reporterStatus, citySubject } from './platform-digital-id.mjs';
// Bind this named entrypoint only to the approved City Worker, never a public HTTP route.
export class CityDigitalIdentity extends WorkerEntrypoint {
 reporterStatus(input){ return reporterStatus(this.env,input) }
 citySubject(input){ return citySubject(this.env,input) }
}
export default worker;
