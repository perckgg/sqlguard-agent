SELECT T1.client_id FROM disp AS T1 INNER JOIN card AS T2 ON T2.disp_id = T1.disp_id WHERE T2.type = 'gold' AND T1.type = 'OWNER'
