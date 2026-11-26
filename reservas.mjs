import {getDatabase} from '@netlify/database';
import {createHandler} from '../../lib/handler.mjs';
let db;
export default createHandler(()=>db??=getDatabase());
export const config={path:['/admin','/admin/','/admin/login','/admin/logout','/api/availability','/api/reservations','/api/admin/reservations','/api/admin/reservations/:id']};
