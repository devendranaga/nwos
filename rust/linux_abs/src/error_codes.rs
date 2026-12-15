#![allow(non_camel_case_types)]

pub enum netos_error_codes {
    Netos_Error_No_Error,
    Netos_Error_Invalid_Ifname,
    Netos_Error_Raw_Sock_Create_Failure,
    Netos_Error_Get_IfFlags_Failed,
    Netos_Error_Set_IfFlags_Failed,
    Netos_Error_Get_Mac_Failed,
    Netos_Error_Raw_Sock_Bind_Failure,
    Netos_Error_Raw_Sock_Not_Open,
    Netos_Error_Raw_Sock_Recv_Timeout,
    Netos_Error_Raw_Sock_Recv_Failure,
    Netos_Error_Raw_Sock_Send_Failure,
}

